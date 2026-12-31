// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ua-rs-sign T14b (ARCH-POS-0013; spec no-decryption-oracle §4.7, §5): Zether on raw storage words. The forge rows
//! (`smartcontracts/vectors/zether/state.json`, `ua-mtx-merge` `test/zether/ZetherStateVectors.t.sol`, real proofs) give the
//! words a reading layer reads and the contract's own views; `state::prepare` rebuilds every `acc`, `pending`, record and leg
//! from the words byte for byte, `state::run` decrypts them, opens the receiver's and the auditor's legs (openings that
//! verify) and proves debits that verify; every word, location and role negative is refused by `prepare`, before the key.
//! UNAUDITED.
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::{json, Value};
use zether_prover::curve::{decode_point, decode_scalar, encode_point, Bls12381, Fr, G};
use zether_prover::keys::ZetherKey;
use zether_prover::schnorr::{verify_opening, Entry, OpeningKind};
use zether_prover::state::{self, LAYOUT, ROOT};
mod cache_box;

type K = ZetherKey<Bls12381>;

fn rows() -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/zether/state.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("{p}"))).unwrap()
}

fn h(v: &Value) -> Vec<u8> {
    hex::decode(&v.as_str().unwrap()[2..]).unwrap()
}

fn pt(v: &Value) -> G<Bls12381> {
    decode_point::<Bls12381>(&h(v)).unwrap()
}

/// The rows' holders: r33_keys.json's `m/12381/60/0/7` (alice), `/1/7` (bob), the fixture's carol, `/1/8` (dave) and the
/// auditor `/0/8`.
fn key(name: &str) -> K {
    let x = match name {
        "alice" => "67c93b3838eb86a76ead85bd6be7ca97ad82758b4ccd30ec58bff013a3392074",
        "bob" => "63a37d32de25c85eafe97a566343e5cae9bf7b957229c247f3ab2c8dc20b1c5a",
        "dave" => "2592aae4a72ff35d24196d8aa5fbf03bb270d3a83056fa7a6b31fb8700bb882e",
        "auditor" => "25f771eaad146dd5c0a479073adf0bdcef837123e5e61770d13bd5f8a9e3e1d9",
        _ => return ZetherKey::from_secret(Fr::<Bls12381>::from(0xCA201u64)).unwrap(),
    };
    ZetherKey::from_secret(decode_scalar::<Bls12381>(&hex::decode(x).unwrap()).unwrap()).unwrap()
}

fn holder(r: &Value) -> &str {
    r["name"].as_str().unwrap().split(':').next().unwrap()
}

/// The location fields of the rows, `ua` the reader's, and small BSGS parameters (the rows' amounts are below 2^11).
fn base(rows: &Value, k: &K) -> Value {
    json!({"curve": "bls12381", "family": "evm", "chainId": rows["chainId"], "chainUid": rows["chainUid"], "token": rows["token"],
        "block": rows["block"], "psid": rows["psid"], "ua": format!("0x{}", hex::encode(k.ua())), "tableBits": 18, "boundBits": 20})
}

fn with(mut v: Value, extra: &Value) -> Value {
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    v
}

fn acct_req(rows: &Value, k: &K, a: &Value) -> Value {
    with(
        base(rows, k),
        &json!({"account": a["account"], "accountData": a["accountData"]}),
    )
}

fn entry_req(rows: &Value, k: &K, e: &Value) -> Value {
    let mut v = with(
        base(rows, k),
        &json!({"fromUA": e["fromUA"], "sendCounter": e["sendCounter"], "entryWords": e["entryWords"],
        "entryPtr": e["entryPtr"], "entrySecondAuditor": hw(&[0; 32]), "entrySecondAuditorMeta": hw(&[0; 32])}),
    );
    for f in ["blob", "memoWords"] {
        if !e[f].is_null() {
            v[f] = e[f].clone();
        }
    }
    v
}

/// The words of an entry's auditor key (CTR-ZTH-0095, ABS-0008): the token's `modes`, the entry's two words, and the key words
/// of its auditor (here the current key: every entry of the main token is of epoch 0, its only epoch).
fn aud_words(rows: &Value, e: &Value) -> Value {
    json!({"modes": rows["modes"], "entryAuditorMeta": e["entryAuditorMeta"], "entryAuditorUA": e["entryAuditorUA"],
        "auditorKeyWords": rows["auditorKeyWords"]})
}

/// `yAud` with the auditor it names, flag 0.
fn named(y: &Value) -> Value {
    let ua = zether_prover::curve::ua_of::<Bls12381>(&pt(y));
    json!({"yAud": y, "auditorUA": format!("0x{}", hex::encode(ua)), "auditorCheck": 0})
}

/// ABS-0016, ZTX-0032: `auditorRead` over the forge rows. Every audited form gives the amounts paid, the recorded auditor and
/// the tax record's public parts, and nothing else (no opening); every refused row is refused by `prepare`, which has no key.
#[test]
fn auditor_read_answers_or_refuses_its_rows() {
    let rows = rows();
    let by = |r: &Value| key(r["key"].as_str().unwrap());
    let accepted = rows["auditorRead"].as_array().unwrap();
    assert_eq!(accepted.len(), 11);
    for r in accepted {
        let out = call("auditorRead", &r["request"], &by(r)).unwrap();
        assert_eq!(out, r["answer"], "{}", r["name"]);
    }
    for r in rows["auditorReadRefused"].as_array().unwrap() {
        let twin = accepted.iter().find(|a| a["name"] == r["twin"]).unwrap();
        assert!(state::prepare("auditorRead", &twin["request"], &by(twin).y).is_ok());
        let what = r["name"].as_str().unwrap();
        refused(what, "auditorRead", &r["request"], &by(r));
    }
}

/// `auditorRead`: one change at a time of a taxed payment's request, and of an ordinary transfer's, that are read.
#[test]
fn auditor_read_refuses_one_change() {
    let rows = rows();
    let all = rows["auditorRead"].as_array().unwrap();
    let aud = key("auditor");
    let taxed = all.iter().find(|r| !r["answer"]["tax"].is_null()).unwrap()["request"].clone();
    let plain = all[1]["request"].clone(); // two legs, on the token without a list
    for v in [&taxed, &plain] {
        assert!(call("auditorRead", v, &aud).is_ok(), "the control");
        for f in [
            "taxWords",
            "modes",
            "entryAuditorMeta",
            "entryAuditorUA",
            "auditorKeyWords",
            "entryWords",
            "entryPtr",
            "entrySecondAuditor",
            "entrySecondAuditorMeta",
        ] {
            let mut x = v.clone();
            x.as_object_mut().unwrap().remove(f);
            refused(f, "auditorRead", &x, &aud);
        }
        for (f, to) in [
            ("sendCounter", json!(9)),
            ("fromUA", json!(hw(&key("bob").ua()))),
            ("ua", json!(hw(&key("bob").ua()))),
            ("index", json!(0)),
            ("kind", json!("auditor")),
            ("envelopeBlob", v["blob"].clone()),
            ("kemPkPayee", json!("0x00")),
        ] {
            refused(f, "auditorRead", &with(v.clone(), &json!({f: to})), &aud);
        }
    }
    let byte = |v: &Value, at: &str, i: usize, to: u8| {
        let mut v = v.clone();
        let mut w = h(v.pointer(at).unwrap());
        assert_ne!(w[i], to, "{at}: a change");
        w[i] = to;
        *v.pointer_mut(at).unwrap() = json!(hw(&w));
        v
    };
    for (what, v) in [
        ("auditorMode NONE", byte(&taxed, "/modes", 10, 0)),
        ("no class", byte(&taxed, "/taxWords/0/word", 11, 0)),
        (
            "a class past the last",
            byte(&taxed, "/taxWords/0/word", 11, 255),
        ),
        ("a fee leg", byte(&taxed, "/taxWords/0/word", 10, 3)),
        ("no copies", byte(&taxed, "/taxWords/0/word", 10, 0)),
        (
            "a flag past the five",
            byte(&taxed, "/taxWords/0/word", 10, 34),
        ),
        ("a high byte", byte(&taxed, "/taxWords/0/word", 0, 1)),
        ("a payId alone", byte(&plain, "/taxWords/2/word", 31, 1)),
        (
            "a record on a transfer",
            byte(&plain, "/taxWords/0/word", 11, 1),
        ),
        ("another slot", byte(&plain, "/taxWords/1/slot", 0, 1)),
    ] {
        refused(what, "auditorRead", &v, &aud);
    }
    let mut two = taxed.clone();
    two["taxWords"].as_array_mut().unwrap().pop();
    refused("two words", "auditorRead", &two, &aud);
    let mut swapped = taxed.clone();
    swapped["taxWords"].as_array_mut().unwrap().swap(0, 1);
    refused("the words out of order", "auditorRead", &swapped, &aud);
}

/// PFS-0002: a transfer without its record, and a record that names another sender, are refused; none stands for a deposit into
/// the pool.
#[test]
fn auditor_read_needs_the_origin_of_a_transfer() {
    let rows = rows();
    let aud = key("auditor");
    let plain = &rows["auditorRead"][1]["request"];
    let mut none = plain.clone();
    for i in 0..3 {
        none["taxWords"][i]["word"] = json!(hw(&[0; 32]));
    }
    refused("no record", "auditorRead", &none, &aud);
    let mut other = plain.clone();
    other["taxWords"][1]["word"] = json!(hw(&key("bob").ua()));
    refused("another sender", "auditorRead", &other, &aud);
}

/// The credits of the forge rows: `(row, prepared, key)`, each amount, sender and reference the contract's own.
fn credits(rows: &Value) -> Vec<(Value, K)> {
    let all = rows["credits"].as_array().unwrap();
    all.iter()
        .map(|r| (r.clone(), key(r["key"].as_str().unwrap())))
        .collect()
}

/// PFS-0001, PFS-0002, PFS-0008: every credit of a receiver from its key and the token's words: the sender, the counter, the
/// reference and its own leg's amount for a transfer in each storage form, the payer, amount and block of a shield.
#[test]
fn received_credits_are_the_contracts() {
    use state::{credit_amount, taxed_credit, Credited};
    let rows = rows();
    let (mut shields, mut transfers, mut taxed) = (0, 0, 0);
    for (r, k) in credits(&rows) {
        let (v, want) = (&r["request"], &r["answer"]);
        let p = state::prepare("receivedCredit", v, &k.y).unwrap();
        let amount = credit_amount(&p, &k).unwrap().unwrap();
        assert_eq!(amount.to_string(), want["amount"].as_str().unwrap());
        match p.credited().unwrap() {
            Credited::Shield { payer, block, .. } => {
                shields += 1;
                assert_eq!(hw(payer), want["payer"]);
                assert_eq!(*block, want["block"].as_u64().unwrap());
                assert!(taxed_credit(&p, &k).is_err());
            }
            of @ (Credited::Transfer { .. } | Credited::Taxed) => {
                let e = p.entry().unwrap();
                assert_eq!(hw(&e.entry_ref), want["entryRef"]);
                assert_eq!(hw(&e.from), want["fromUA"]);
                assert_eq!(e.send_counter, want["sendCounter"].as_u64().unwrap());
                let class = p.taxed().map_or(0, |t| t.entry.tax_class);
                assert_eq!(u64::from(class), want["taxClass"].as_u64().unwrap());
                assert_eq!(*of == Credited::Taxed, class != 0);
                // the world set its class once, no least amount and no fee floors
                assert_eq!(e.versions, [u16::from(class != 0), 0, 0]);
                assert_eq!(taxed_credit(&p, &k).is_ok(), class != 0);
                transfers += 1;
                taxed += usize::from(class != 0);
                assert!(e.memo.is_some() || class == 0);
            }
            of => panic!("{of:?}"),
        }
        // no answer of the command's through the general door
        assert!(call("receivedCredit", v, &k).is_err());
    }
    assert_eq!((shields, transfers, taxed), (2, 9, 4));
    // PFS-0017: one of the payments took the public fee, bit 16 of its record's flags
    let charged = rows["credits"].as_array().unwrap().iter();
    let charged = charged.filter(|r| r["answer"]["taxClass"] == 1);
    let charged = charged.filter(|r| h(&r["request"]["taxWords"][0]["word"])[10] & 16 != 0);
    assert_eq!(charged.count(), 1);
}

/// PFS-0007's rule and every word of a credit: one change at a time refused before the key; a word with no record or with two is
/// told as such and is never an amount.
#[test]
fn received_credit_refuses_one_change() {
    use state::{credit_amount, Credited};
    let rows = rows();
    let all = credits(&rows);
    let of = |f: &dyn Fn(&Value) -> bool| {
        let (r, k) = all.iter().find(|(r, _)| f(&r["answer"])).unwrap();
        (r["request"].clone(), k)
    };
    let (plain, k) = of(&|a| a["taxClass"] == 0);
    let (taxed, kt) = of(&|a| a["taxClass"] == 1);
    let (shield, ks) = of(&|a| a["taxClass"].is_null());
    let alice = key("alice");
    let flip = |v: &Value, at: &str, i: usize| {
        let mut v = v.clone();
        let mut w = h(v.pointer(at).unwrap());
        w[i] ^= 1;
        *v.pointer_mut(at).unwrap() = json!(hw(&w));
        v
    };
    for (what, v, k) in [
        ("the index slot", flip(&plain, "/indexWords/0/slot", 31), k),
        ("the word", flip(&plain, "/indexWords/0/word", 31), k),
        ("the sender", flip(&plain, "/taxWords/1/word", 31), k),
        ("the counter", flip(&plain, "/taxWords/0/word", 9), k),
        ("a payId alone", flip(&plain, "/taxWords/2/word", 31), k),
        ("a class alone", flip(&plain, "/taxWords/0/word", 11), k),
        ("a flag alone", flip(&plain, "/taxWords/0/word", 10), k),
        ("a high byte", flip(&plain, "/taxWords/0/word", 0), k),
        (
            "the spend's slot",
            flip(&plain, "/nullifierWords/0/slot", 31),
            k,
        ),
        ("no class", flip(&taxed, "/taxWords/0/word", 11), kt),
        (
            "the shield's slot",
            flip(&shield, "/shieldWords/0/slot", 31),
            ks,
        ),
        ("a payer's UA", flip(&shield, "/shieldWords/1/word", 0), ks),
        ("another reader", plain.clone(), &alice),
    ] {
        refused(what, "receivedCredit", &v, k);
    }
    // the versions of a taxed payment are no ordinary transfer's
    let hash = all
        .iter()
        .find(|(r, _)| r["answer"]["taxClass"] == 0 && !r["request"]["blob"].is_null());
    let (hash, kh) = hash.map(|(r, k)| (r["request"].clone(), k)).unwrap();
    let mut v = hash.clone();
    let mut w = h(&v["entryPtr"]);
    w[11] = 1;
    v["entryPtr"] = json!(hw(&w));
    refused("versions", "receivedCredit", &v, kh);
    // PFS-0011: a payment without a fee leg has no version of the fee floors
    let at = |v: &Value, i: usize| h(&v["taxWords"][0]["word"])[i];
    let bare = all
        .iter()
        .find(|(r, _)| r["answer"]["taxClass"] == 1 && at(&r["request"], 10) & 1 == 0);
    let (bare, kb) = bare.map(|(r, k)| (r["request"].clone(), k)).unwrap();
    refused(
        "the floors' version",
        "receivedCredit",
        &flip(&bare, "/entryPtr", 7),
        kb,
    );
    // PFS-0017: the flags hold the public fee's bit, 16, and none above it
    let flag = |by: u8| {
        let mut v = bare.clone();
        let mut w = h(&v["taxWords"][0]["word"]);
        w[10] = at(&bare, 10) & 15 | by;
        v["taxWords"][0]["word"] = json!(hw(&w));
        v
    };
    for by in [0, 16] {
        assert!(state::prepare("receivedCredit", &flag(by), &kb.y).is_ok());
    }
    for by in [32, 64, 128] {
        refused("a flag above", "receivedCredit", &flag(by), kb);
    }
    for (v, k, more) in [
        (&plain, k, "shieldWords"),
        (&plain, k, "envelopeBlob"),
        (&plain, k, "spend"),
        (&shield, ks, "taxWords"),
        (&shield, ks, "nullifierWords"),
        (&shield, ks, "entryWords"),
        (&shield, ks, "entrySecondAuditor"),
        (&plain, k, "secondTaxWords"),
        (&plain, k, "payIdWords"),
    ] {
        let with_it = with(v.clone(), &json!({more: taxed["taxWords"]}));
        refused(more, "receivedCredit", &with_it, k);
    }
    for (v, k, less) in [
        (&plain, k, "taxWords"),
        (&plain, k, "nullifierWords"),
        (&plain, k, "entryWords"),
        (&plain, k, "entrySecondAuditor"),
        (&plain, k, "entrySecondAuditorMeta"),
        (&shield, ks, "shieldWords"),
    ] {
        let mut v = v.clone();
        v.as_object_mut().unwrap().remove(less);
        refused(less, "receivedCredit", &v, k);
    }
    // no shield where the index is 0
    let mut none = shield.clone();
    none["shieldWords"][0]["word"] = json!(hw(&[0; 32]));
    refused("no shield", "receivedCredit", &none, ks);
    // both records, or neither
    let mut both = plain.clone();
    let mut spent = [0; 32];
    spent[31] = 1;
    both["nullifierWords"][0]["word"] = json!(hw(&spent));
    let mut neither = plain.clone();
    for i in 0..3 {
        neither["taxWords"][i]["word"] = json!(hw(&[0; 32]));
    }
    for (v, want) in [(both, true), (neither, false)] {
        let p = state::prepare("receivedCredit", &v, &k.y).unwrap();
        let word = h(&plain["indexWords"][0]["word"]).try_into().unwrap();
        let of = Credited::Unresolved { word, both: want };
        assert_eq!(p.credited(), Some(&of));
        assert_eq!(credit_amount(&p, k), Ok(None));
    }
}

/// `auditorRead`: a leg above the caller's bound is reported beside the others and has no amount.
#[test]
fn auditor_read_reports_a_leg_above_the_bound() {
    let rows = rows();
    let all = rows["auditorRead"].as_array().unwrap();
    let r = all.iter().find(|r| !r["answer"]["tax"].is_null()).unwrap();
    let low = with(r["request"].clone(), &json!({"boundBits": 9})); // the net is 1000
    let out = call("auditorRead", &low, &key("auditor")).unwrap();
    let mut want = r["answer"].clone();
    want["legs"][0] = json!({"toUA": want["legs"][0]["toUA"], "aboveBound": true});
    assert_eq!(out, want);
}

fn rng() -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(7)
}

fn call(cmd: &str, v: &Value, k: &K) -> Result<Value, String> {
    state::call_with_key(cmd, v, k, &mut rng())
}

fn refused(what: &str, cmd: &str, v: &Value, k: &K) {
    assert!(
        state::prepare(cmd, v, &k.y).is_err(),
        "{what}: prepare must refuse"
    );
}

#[test]
fn layout_is_the_pin_of_the_rows() {
    let l = &rows()["layout"];
    assert_eq!(l["id"], "scaas.zether");
    assert_eq!(h(&l["root"]), ROOT);
    let labels: Vec<&str> = l["labels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    for (label, slot, inner, byte, width) in LAYOUT {
        let i = labels
            .iter()
            .position(|x| x == label)
            .unwrap_or_else(|| panic!("{label} not pinned"));
        let at = |k: &str| l[k][i].as_u64().unwrap();
        assert_eq!(
            (
                at("slots"),
                at("inner"),
                at("bytes") as usize,
                at("widths") as usize
            ),
            (*slot, *inner, *byte, *width),
            "{label}"
        );
    }
}

#[test]
fn accounts_rebuild_and_decrypt() {
    let rows = rows();
    for a in rows["accounts"].as_array().unwrap() {
        let k = key(holder(a));
        let v = acct_req(&rows, &k, a);
        let p = state::prepare("balance", &v, &k.y).unwrap();
        let acc = p.account().unwrap();
        let view = &a["view"];
        for (got, want) in [
            (acc.acc.c, "accC"),
            (acc.acc.d, "accD"),
            (acc.pending.c, "pendingC"),
            (acc.pending.d, "pendingD"),
        ] {
            assert_eq!(
                encode_point::<Bls12381>(&got),
                h(&view[want]),
                "{}: {want}",
                a["name"]
            );
        }
        assert_eq!(
            (acc.acc_seq, acc.pending_seq, acc.send_counter),
            (
                view["accSeq"].as_u64().unwrap(),
                view["pendingSeq"].as_u64().unwrap(),
                view["sendCounter"].as_u64().unwrap()
            ),
            "{}",
            a["name"]
        );
        let b = call("balance", &v, &k).unwrap();
        assert_eq!(
            b["amount"],
            a["balance"].as_u64().unwrap().to_string(),
            "{}",
            a["name"]
        );
        assert_eq!(
            call("pendingBalance", &v, &k).unwrap()["amount"],
            a["pending"].as_u64().unwrap().to_string(),
            "{}",
            a["name"]
        );
        let bal = a["balance"].as_u64().unwrap();
        let mut v = v.clone();
        for f in ["tableBits", "boundBits"] {
            v.as_object_mut().unwrap().remove(f);
        }
        // T15l (Fable P3-1): the holder's sealed box, never a plain number; its entry only at the words' accSeq
        let seq = a["view"]["accSeq"].as_u64().unwrap();
        let bx = |b: u64, s: u64| {
            with(
                v.clone(),
                &json!({"cacheBox": cache_box::entry(&k, &rows["token"], b, s)}),
            )
        };
        assert_eq!(
            call("checkBalance", &bx(bal, seq), &k).unwrap()["ok"],
            true,
            "{}",
            a["name"]
        );
        assert_eq!(
            call("checkBalance", &bx(bal + 1, seq), &k).unwrap()["ok"],
            false
        );
        assert_eq!(
            call("checkBalance", &bx(bal, seq + 1), &k).unwrap()["ok"],
            false,
            "a stale entry"
        );
        assert!(
            call(
                "checkBalance",
                &with(v.clone(), &json!({"balance": bal})),
                &k
            )
            .is_err(),
            "a plain number"
        );
        let other = key(if holder(a) == "alice" { "bob" } else { "alice" });
        let foreign = with(
            v.clone(),
            &json!({"cacheBox": cache_box::entry(&other, &rows["token"], bal, seq)}),
        );
        assert!(
            call("checkBalance", &foreign, &k).is_err(),
            "another key's box"
        );
        let no_entry = with(
            v.clone(),
            &json!({"cacheBox": cache_box::seal(&k, &json!({}))}),
        );
        assert!(
            call("checkBalance", &no_entry, &k).is_err(),
            "no entry for this UA and token"
        );
        // the holder's own box, but its only entry is another UA's (or another token's) at the right balance
        let tok = rows["token"].as_str().unwrap().to_lowercase();
        for id in [
            format!("0x{}:{tok}", hex::encode(other.ua())),
            format!("0x{}:0x{}", hex::encode(k.ua()), "11".repeat(20)),
        ] {
            let wrong = with(
                v.clone(),
                &json!({"cacheBox": cache_box::seal(&k, &json!({ id.clone(): {"balance": bal.to_string(), "accSeq": seq} }))}),
            );
            assert!(
                call("checkBalance", &wrong, &k).is_err(),
                "{id}: not this key's entry"
            );
        }
    }
}

#[test]
fn entries_rebuild_and_open_for_the_receiver_and_the_auditor() {
    let rows = rows();
    let aud = key("auditor");
    let mut audited = 0;
    for e in rows["entries"].as_array().unwrap() {
        let view = &e["view"];
        for (j, ua) in e["to"].as_array().unwrap().iter().enumerate() {
            let name = ["alice", "bob", "carol", "dave"]
                .into_iter()
                .find(|n| hex::encode(key(n).ua()) == ua.as_str().unwrap()[2..])
                .unwrap();
            let k = key(name);
            let v = with(
                entry_req(&rows, &k, e),
                &json!({"kind": "receiver", "index": j}),
            );
            let p = state::prepare("openDisclosure", &v, &k.y).unwrap();
            let x = p.entry().unwrap();
            assert_eq!(x.record, h(&view["transferEntry"]), "{}", e["name"]);
            assert_eq!(
                x.memo.clone().unwrap_or_default(),
                h(&view["transferMemo"]),
                "{}",
                e["name"]
            );
            let leg = x.leg(j).unwrap();
            let want = h(&view["legs"][j]["ciphertext"]);
            let got: Vec<u8> = [leg[1], leg[2], leg[3], leg[4]]
                .iter()
                .flat_map(encode_point::<Bls12381>)
                .collect();
            assert_eq!(got, want, "{} leg {j}", e["name"]);
            assert_eq!(encode_point::<Bls12381>(&leg[0]), h(&view["legs"][j]["Yt"]));
            let amount = e["amounts"][j].as_u64().unwrap();
            let entry = |y_a| Entry {
                chain_id: rows["chainId"].as_u64().unwrap(),
                chain_uid: h(&rows["chainUid"]).try_into().unwrap(),
                token: h(&rows["token"]).try_into().unwrap(),
                entry_ref: h(&e["entryRef"]).try_into().unwrap(),
                index: j as u64,
                y_t: leg[0],
                c_out: leg[1],
                d_out: leg[2],
                y_a,
                c_aud: leg[3],
                d_aud: leg[4],
            };
            let out = call("openDisclosure", &v, &k).unwrap();
            assert_eq!(out["amount"], amount.to_string());
            verify_opening(
                &entry(G::default()),
                amount,
                OpeningKind::ReceiverX,
                &h(&out["opening"]),
            )
            .unwrap();
            if leg[3] != G::default() {
                audited += 1;
                let v = with(
                    with(entry_req(&rows, &aud, e), &aud_words(&rows, e)),
                    &json!({"kind": "auditor", "index": j}),
                );
                let out = call("openDisclosure", &v, &aud).unwrap();
                assert_eq!(out["amount"], amount.to_string());
                verify_opening(
                    &entry(pt(&rows["auditorY"])),
                    amount,
                    OpeningKind::Auditor,
                    &h(&out["opening"]),
                )
                .unwrap();
            }
        }
    }
    assert_eq!(
        audited, 3,
        "the single entry and the audited BUNDLE entry's two legs"
    );
}

fn verify(cmd: &str, out: &Value) -> bool {
    let r = zether_prover::api::call(
        cmd,
        &json!({"curve": "bls12381", "statement": out["statement"], "proof": out["proof"]})
            .to_string(),
    );
    serde_json::from_str::<Value>(&r.unwrap()).unwrap()["ok"] == true
}

#[test]
fn debits_over_rebuilt_words_verify() {
    let rows = rows();
    let a = &rows["accounts"][0];
    let (alice, bob, carol) = (key("alice"), key("bob"), key("carol"));
    let y = |k: &K| format!("0x{}", hex::encode(encode_point::<Bls12381>(&k.y)));
    let v = with(
        acct_req(&rows, &alice, a),
        &with(json!({"validUntilBlock": 1000}), &named(&rows["auditorY"])),
    );
    let seq = a["view"]["accSeq"].as_u64().unwrap();
    let bx = |b: u64, s: u64| json!(cache_box::entry(&alice, &rows["token"], b, s));
    let t = call(
        "proveTransfer",
        &with(
            v.clone(),
            &json!({"yTo": y(&bob), "amount": 10, "cacheBox": bx(843, seq)}),
        ),
        &alice,
    )
    .unwrap();
    assert!(verify("verifyTransfer", &t));
    // a stale entry (another accSeq): the balance by BSGS
    let t = call(
        "proveTransfer",
        &with(
            v.clone(),
            &json!({"yTo": y(&bob), "amount": 10, "cacheBox": bx(844, seq + 1)}),
        ),
        &alice,
    )
    .unwrap();
    assert!(verify("verifyTransfer", &t));
    assert!(
        call(
            "proveTransfer",
            &with(
                v.clone(),
                &json!({"yTo": y(&bob), "amount": 10, "balance": 843})
            ),
            &alice
        )
        .is_err(),
        "a plain number"
    );
    // the balance from the rebuilt acc by BSGS when the caller gives none
    let t = call(
        "proveTransfer",
        &with(v.clone(), &json!({"yTo": y(&bob), "amount": 10})),
        &alice,
    )
    .unwrap();
    assert!(verify("verifyTransfer", &t));
    assert!(
        call(
            "proveTransfer",
            &with(
                v.clone(),
                &json!({"yTo": y(&bob), "amount": 10, "cacheBox": bx(844, seq)})
            ),
            &alice
        )
        .is_err(),
        "a balance hint that does not decrypt from the rebuilt acc"
    );
    let m = call(
        "proveTransferMulti",
        &with(
            v.clone(),
            &json!({"mode": "bundle", "recipients": [{"yTo": y(&bob), "amount": 3},
        {"yTo": y(&carol), "amount": 0}]}),
        ),
        &alice,
    )
    .unwrap();
    assert!(verify("verifyTransferMulti", &m));
    let mut b = v.clone();
    for f in ["yAud", "auditorUA", "auditorCheck"] {
        b.as_object_mut().unwrap().remove(f);
    }
    let u = call(
        "proveBurn",
        &with(
            b,
            &json!({"amount": 5, "recipient": "0x00000000000000000000000000000000000b0c00"}),
        ),
        &alice,
    )
    .unwrap();
    assert!(verify("verifyBurn", &u));
}

#[test]
fn word_location_and_role_negatives_are_refused_before_the_key() {
    let rows = rows();
    let a = &rows["accounts"][0];
    let alice = key("alice");
    let v = acct_req(&rows, &alice, a);
    assert!(
        state::prepare("balance", &v, &alice.y).is_ok(),
        "positive control"
    );
    let set = |k: &str, x: Value| {
        let mut o = v.clone();
        o[k] = x;
        o
    };
    let mut words = a["account"].clone();
    words.as_array_mut().unwrap().pop();
    let mut data = a["accountData"].clone();
    let first = data[0]["word"].clone();
    data[0]["word"] = data[1]["word"].clone();
    data[1]["word"] = first;
    let mut slot_off = a["accountData"].clone();
    slot_off[0]["slot"] = slot_off[1]["slot"].clone();
    let mut extra = a["accountData"].clone();
    extra
        .as_array_mut()
        .unwrap()
        .push(a["accountData"][0].clone());
    let mut short = a["accountData"].clone();
    short.as_array_mut().unwrap().pop();
    for (what, x) in [
        ("another family", set("family", json!("soroban"))),
        (
            "another psid",
            set("psid", json!(format!("0x{}", "11".repeat(32)))),
        ),
        (
            "another reader's ua",
            set("ua", rows["accounts"][1]["ua"].clone()),
        ),
        ("five account words", set("account", words)),
        ("data words swapped (not a point)", set("accountData", data)),
        ("a data slot out of place", set("accountData", slot_off)),
        ("an extra data word", set("accountData", extra)),
        ("a missing data word", set("accountData", short)),
        (
            "a raw acc",
            set(
                "acc",
                json!({"C": a["view"]["accC"], "D": a["view"]["accD"]}),
            ),
        ),
        ("a raw sendCounter", set("sendCounter", json!(3))),
        ("a key object", set("key", json!({"x": "0x01"}))),
        ("another curve", set("curve", json!("bn254"))),
    ] {
        refused(what, "balance", &x, &alice);
    }
    // a raw ciphertext beside the words, on every account command
    for cmd in [
        "balance",
        "checkBalance",
        "pendingBalance",
        "proveTransfer",
        "proveTransferMulti",
        "proveBurn",
    ] {
        let mut ok = v.clone();
        ok.as_object_mut()
            .unwrap()
            .retain(|f, _| state::allowed(cmd, f));
        assert!(
            state::prepare(cmd, &ok, &alice.y).is_ok(),
            "{cmd}: positive control"
        );
        for (f, x) in [("acc", "acc"), ("ct", "acc"), ("pending", "pending")] {
            let mut r = ok.clone();
            r[f] = json!({"C": a["view"][format!("{x}C")], "D": a["view"][format!("{x}D")]});
            refused(&format!("{cmd} with a raw {f}"), cmd, &r, &alice);
        }
    }
    // bob's account words read with alice's ua: the slots are not hers
    refused(
        "another account's words",
        "balance",
        &acct_req(&rows, &alice, &rows["accounts"][1]),
        &alice,
    );
    // the words of an account whose pending was rolled cannot claim a pending point
    let bob = key("bob");
    let b = &rows["accounts"][1];
    let mut w = b["account"].clone();
    let c = w[4].as_str().unwrap().to_string();
    // big-endian hex: sendCounter [2, 18), lastRolledPendingSeq [18, 34), pendingSeq [34, 50), accSeq [50, 66)
    w[4] = json!(format!("{}{}{}", &c[..18], &c[34..50], &c[34..])); // lastRolledPendingSeq := pendingSeq
    refused(
        "pending set although nothing is new",
        "balance",
        &with(acct_req(&rows, &bob, b), &json!({"account": w})),
        &bob,
    );

    // entries
    let e = &rows["entries"][1]; // BUNDLE, audited, legs [bob, carol]
    let carol = key("carol");
    let r = with(
        entry_req(&rows, &bob, e),
        &json!({"kind": "receiver", "index": 0}),
    );
    assert!(
        state::prepare("openDisclosure", &r, &bob.y).is_ok(),
        "positive control"
    );
    let aud = key("auditor");
    let ra = with(
        with(entry_req(&rows, &aud, e), &aud_words(&rows, e)),
        &json!({"kind": "auditor", "index": 0}),
    );
    assert!(
        state::prepare("openDisclosure", &ra, &aud.y).is_ok(),
        "positive control"
    );
    let none = {
        let m = rows["modes"].as_str().unwrap();
        format!("{}00{}", &m[..22], &m[24..]) // auditorMode (byte 21 from the low end) := NONE
    };
    let hash = &rows["entries"][2]; // HASH, auditor left out, legs [carol, bob]
    let alice = key("alice");
    let own = with(entry_req(&rows, &alice, e), &aud_words(&rows, e));
    assert!(
        state::prepare("recoverTransfer", &own, &alice.y).is_ok(),
        "positive control: the sender's own entry"
    );
    for (what, cmd, x, k) in [
        (
            "a foreign leg (carol's) on bob's handle",
            "openDisclosure",
            with(r.clone(), &json!({"index": 1})),
            &bob,
        ),
        (
            "bob's leg on carol's handle",
            "openDisclosure",
            with(
                entry_req(&rows, &carol, e),
                &json!({"kind": "receiver", "index": 0}),
            ),
            &carol,
        ),
        (
            "a leg outside the entry",
            "openDisclosure",
            with(r.clone(), &json!({"index": 2})),
            &bob,
        ),
        (
            "another sendCounter (entryRef not recomputed to these words)",
            "openDisclosure",
            with(r.clone(), &json!({"sendCounter": 0})),
            &bob,
        ),
        (
            "another fromUA",
            "openDisclosure",
            with(r.clone(), &json!({"fromUA": rows["accounts"][1]["ua"]})),
            &bob,
        ),
        (
            "an auditor read on a receiver handle",
            "openDisclosure",
            with(
                ra.clone(),
                &json!({"ua": format!("0x{}", hex::encode(bob.ua()))}),
            ),
            &bob,
        ),
        (
            "a receiver read on the auditor handle",
            "openDisclosure",
            with(ra.clone(), &json!({"kind": "receiver"})),
            &aud,
        ),
        (
            "an auditor read with auditorMode NONE",
            "openDisclosure",
            with(ra.clone(), &json!({"modes": none})),
            &aud,
        ),
        (
            "an auditor read of a leg without a copy",
            "openDisclosure",
            with(
                with(entry_req(&rows, &aud, hash), &aud_words(&rows, hash)),
                &json!({"kind": "auditor", "index": 0}),
            ),
            &aud,
        ),
        (
            "a sender's command on the receiver's handle",
            "recoverTransfer",
            with(entry_req(&rows, &bob, e), &aud_words(&rows, e)),
            &bob,
        ),
        (
            "openMemo of an inline entry",
            "openMemo",
            entry_req(&rows, &key("alice"), e),
            &key("alice"),
        ),
        (
            "a raw entry",
            "openDisclosure",
            with(r.clone(), &json!({"entry": e["view"]["transferEntry"]})),
            &bob,
        ),
        (
            "a raw leg",
            "openDisclosure",
            with(
                r.clone(),
                &json!({"Cout": e["view"]["legs"][0]["ciphertext"]}),
            ),
            &bob,
        ),
        (
            "an amount from the caller",
            "openDisclosure",
            with(r.clone(), &json!({"amount": 30})),
            &bob,
        ),
    ] {
        refused(what, cmd, &x, k);
    }
    // commit-reveal: the blob, the pointer and the memo bound to the entry
    let rh = with(
        entry_req(&rows, &carol, hash),
        &json!({"kind": "receiver", "index": 0}),
    );
    assert!(
        state::prepare("openDisclosure", &rh, &carol.y).is_ok(),
        "positive control"
    );
    let mut blob = hash["blob"].clone();
    blob["address"] = json!(format!("0x{}", "11".repeat(20)));
    let mut code = hash["blob"].clone();
    code["code"] = json!(format!(
        "0x01{}",
        &hash["blob"]["code"].as_str().unwrap()[4..]
    ));
    let mut memo = hash["memoWords"].clone();
    memo[1]["word"] = json!(format!("0x{}", "00".repeat(32))); // the salt no longer the record's
    for (what, x) in [
        (
            "a blob of another pointer",
            with(rh.clone(), &json!({"blob": blob})),
        ),
        (
            "not an SSTORE2 code",
            with(rh.clone(), &json!({"blob": code})),
        ),
        (
            "a memo of another record",
            with(rh.clone(), &json!({"memoWords": memo})),
        ),
        (
            "a pointer with an inline record",
            with(rh.clone(), &json!({"entryWords": e["entryWords"]})),
        ),
        (
            "an inline entry with a blob",
            with(r.clone(), &json!({"blob": hash["blob"]})),
        ),
    ] {
        refused(
            what,
            "openDisclosure",
            &x,
            if what.starts_with("an inline") {
                &bob
            } else {
                &carol
            },
        );
    }
}

/// `a + i` (mod 2^256), big-endian.
fn add(a: &[u8; 32], i: u64) -> [u8; 32] {
    let mut o = *a;
    let mut c = u128::from(i);
    for b in o.iter_mut().rev() {
        let t = u128::from(*b) + (c & 0xff);
        *b = t as u8;
        c = (c >> 8) + (t >> 8);
    }
    o
}

fn kk(b: &[u8]) -> [u8; 32] {
    zether_prover::curve::keccak256(b)
}

fn hw(w: &[u8]) -> String {
    format!("0x{}", hex::encode(w))
}

/// `[{slot, word}]` of a long-form `bytes` `b` at slot `s`: the length slot, then the data slots.
fn bytes_words(s: &[u8; 32], b: &[u8]) -> Value {
    let mut len = [0u8; 32];
    len[24..].copy_from_slice(&(2 * b.len() as u64 + 1).to_be_bytes());
    let mut out = vec![json!({"slot": hw(s), "word": hw(&len)})];
    let d = kk(s);
    for (i, c) in b.chunks(32).enumerate() {
        let mut w = [0u8; 32];
        w[..c.len()].copy_from_slice(c);
        out.push(json!({"slot": hw(&add(&d, i as u64)), "word": hw(&w)}));
    }
    Value::Array(out)
}

/// The sender's recovery and memo from the words of entries the prover made (a reading layer's words of a chain that took
/// them: the record inline, or by a pointer with the memo), not from calldata.
#[test]
fn the_sender_recovers_its_own_entries_from_words() {
    let rows = rows();
    let (alice, bob, carol) = (key("alice"), key("bob"), key("carol"));
    let y = |k: &K| hw(&encode_point::<Bls12381>(&k.y));
    let v = with(
        with(
            acct_req(&rows, &alice, &rows["accounts"][0]),
            &named(&rows["auditorY"]),
        ),
        &json!({"validUntilBlock": 1000,
        "cacheBox": cache_box::entry(&alice, &rows["token"], 843, rows["accounts"][0]["view"]["accSeq"].as_u64().unwrap()),
        "recipients": [{"yTo": y(&bob), "amount": 7}, {"yTo": y(&carol), "amount": 0}]}),
    );
    let ns = |n: u64| add(&h(&rows["layout"]["root"]).try_into().unwrap(), n);
    let map = |k: &[u8], n: u64| kk(&[k, &ns(n)].concat());
    for mode in ["bundle", "compact"] {
        let out = call(
            "proveTransferMulti",
            &with(v.clone(), &json!({"mode": mode})),
            &alice,
        )
        .unwrap();
        let (r, entry_ref) = (h(&out["bundles"]), h(&out["entryRef"]));
        let sc = rows["accounts"][0]["view"]["sendCounter"].clone();
        let mut req = with(
            base(&rows, &alice),
            &json!({"fromUA": rows["accounts"][0]["ua"], "sendCounter": sc,
                "entrySecondAuditor": hw(&[0; 32]), "entrySecondAuditorMeta": hw(&[0; 32])}),
        );
        if mode == "bundle" {
            req["entryWords"] = bytes_words(&map(&entry_ref, 9), &r);
            req["entryPtr"] = json!(hw(&[0; 32]));
        } else {
            let ptr = [0x5Au8; 20];
            req["entryWords"] = json!([{"slot": hw(&map(&entry_ref, 9)), "word": hw(&[0; 32])}]);
            req["entryPtr"] = json!(hw(&[&[0u8; 12][..], &ptr].concat()));
            req["blob"] = json!({"address": hw(&ptr), "code": hw(&[&[0u8][..], &r].concat())});
            req["memoWords"] = bytes_words(&map(&entry_ref, 11), &h(&out["memo"]));
            let mut om = req.clone();
            for f in ["tableBits", "boundBits"] {
                om.as_object_mut().unwrap().remove(f);
            }
            let m = call("openMemo", &om, &alice).unwrap();
            assert_eq!(m["legs"][0]["amount"], "7");
            assert_eq!(m["legs"][1]["toUA"], hw(&carol.ua()));
        }
        req["auditorKeyWords"] = rows["auditorKeyWords"].clone();
        req["modes"] = rows["modes"].clone();
        req["entryAuditorMeta"] = json!(hw(&[0; 32]));
        req["entryAuditorUA"] = json!(hw(&[0; 32]));
        let rec = call("recoverTransfer", &req, &alice).unwrap();
        assert_eq!(rec["entryRef"], out["entryRef"], "{mode}");
        assert_eq!(rec["bundles"], out["bundles"], "{mode}");
        assert_eq!(
            (
                rec["legs"][0]["amount"].clone(),
                rec["legs"][1]["amount"].clone()
            ),
            (json!("7"), json!("0")),
            "{mode}"
        );
        // bob, a recipient, is no sender of it
        let mut theirs = req.clone();
        theirs["ua"] = json!(hw(&bob.ua()));
        refused("a recipient's recovery", "recoverTransfer", &theirs, &bob);
    }
}

/// Set-auditor A3 (CTR-ZTH-0095, spec §9, T11): the `epochs` rows, a token whose auditor was replaced once (epoch 0 the
/// auditor `m/12381/60/0/8`, epoch 1 `m/12381/60/1/8`). Each entry's auditor is its epoch's key: that key opens its legs; the
/// other epoch's key is refused by `prepare`, before any key use; the entry's key words at the other epoch's slot are refused
/// too; an entry epoch past the token's is refused.
#[test]
fn auditor_epochs_bind_the_entry_key() {
    let rows = rows();
    let ep = &rows["epochs"];
    let (old, new, alice) = (key("auditor"), key("dave"), key("alice"));
    let at = |k: &K, e: &Value| with(entry_req(&rows, k, e), &json!({"token": ep["token"]}));
    let keys = |epoch: u64| {
        if epoch == 0 {
            ep["auditorKeyWords0"].clone()
        } else {
            ep["auditorKeyWords"].clone()
        }
    };
    let words = |e: &Value, epoch: u64| {
        json!({"modes": ep["modes"], "entryAuditorMeta": e["entryAuditorMeta"],
        "entryAuditorUA": e["entryAuditorUA"], "auditorKeyWords": keys(epoch)})
    };
    let mut seen = [0usize; 2];
    for (i, e) in ep["entries"].as_array().unwrap().iter().enumerate() {
        let epoch = ep["entryEpochs"][i].as_u64().unwrap();
        assert_eq!(
            u64::from_str_radix(&e["entryAuditorMeta"].as_str().unwrap()[2..], 16).unwrap(),
            1 << 40 | epoch, // the shared auditor's
            "{}",
            e["name"]
        );
        let (mine, other) = if epoch == 0 {
            (&old, &new)
        } else {
            (&new, &old)
        };
        for j in 0..e["to"].as_array().unwrap().len() {
            let v =
                |k: &K, w: &Value| with(with(at(k, e), w), &json!({"kind": "auditor", "index": j}));
            let out = call("openDisclosure", &v(mine, &words(e, epoch)), mine).unwrap();
            assert_eq!(
                out["amount"],
                e["amounts"][j].as_u64().unwrap().to_string(),
                "{} leg {j}",
                e["name"]
            );
            refused(
                "the other epoch's auditor",
                "openDisclosure",
                &v(other, &words(e, epoch)),
                other,
            );
            let mut slot = words(e, epoch);
            slot["auditorKeyWords"] = keys(1 - epoch);
            refused(
                "the key words of the other epoch's slot",
                "openDisclosure",
                &v(mine, &slot),
                mine,
            );
            seen[epoch as usize] += 1;
        }
    }
    assert_eq!(seen, [1, 3], "one audited leg at epoch 0, three at epoch 1");
    // an entry word past the token's epoch is refused
    let e = &ep["entries"][1];
    let past = with(
        at(&alice, e),
        &json!({"modes": ep["modes"], "entryAuditorMeta": format!("0x{:064x}", 1u64 << 40 | 2),
            "entryAuditorUA": hw(&[0; 32]), "auditorKeyWords": keys(1)}),
    );
    refused(
        "an entry epoch past the token's",
        "recoverTransfer",
        &past,
        &alice,
    );
}

/// Set-auditor A3: the sender's recovery rebuilds the auditor copies with the key of the entry's epoch. An entry the prover
/// encrypts to the epoch-1 key (`m/12381/60/1/8`) recovers with the words of epoch 1 (`modes` of the `epochs` token, the
/// entry word 1, the current key's words); words that name epoch 0 and its key (consistent, so `prepare` passes) fail.
#[test]
fn the_sender_recovers_with_the_entry_epoch_key() {
    let rows = rows();
    let ep = &rows["epochs"];
    let (alice, bob, dave) = (key("alice"), key("bob"), key("dave"));
    let y = |k: &K| hw(&encode_point::<Bls12381>(&k.y));
    let v = with(
        with(
            acct_req(&rows, &alice, &rows["accounts"][0]),
            &named(&json!(y(&dave))),
        ),
        &json!({"validUntilBlock": 1000,
        "recipients": [{"yTo": y(&bob), "amount": 6}]}),
    );
    let ns = |n: u64| add(&h(&rows["layout"]["root"]).try_into().unwrap(), n);
    let map = |k: &[u8], n: u64| kk(&[k, &ns(n)].concat());
    let out = call(
        "proveTransferMulti",
        &with(v, &json!({"mode": "bundle"})),
        &alice,
    )
    .unwrap();
    let (r, entry_ref) = (h(&out["bundles"]), h(&out["entryRef"]));
    let sc = rows["accounts"][0]["view"]["sendCounter"].clone();
    let req = with(
        base(&rows, &alice),
        &json!({"fromUA": rows["accounts"][0]["ua"], "sendCounter": sc,
        "entryWords": bytes_words(&map(&entry_ref, 9), &r), "entryPtr": hw(&[0; 32]), "modes": ep["modes"],
        "entrySecondAuditor": hw(&[0; 32]), "entrySecondAuditorMeta": hw(&[0; 32])}),
    );
    let shared = |epoch: u8| {
        let mut w = [0u8; 32];
        (w[26], w[31]) = (1, epoch);
        hw(&w)
    };
    let good = with(
        req.clone(),
        &json!({"entryAuditorMeta": shared(1), "entryAuditorUA": hw(&[0; 32]), "auditorKeyWords": ep["auditorKeyWords"]}),
    );
    let rec = call("recoverTransfer", &good, &alice).unwrap();
    assert_eq!(rec["entryRef"], out["entryRef"]);
    assert_eq!(rec["legs"][0]["amount"], json!("6"));
    // ABS-0008: the same entry recorded to dave as a listed auditor, his key in the list entry's slots
    let key_slot = add(&map(&dave.ua(), 20), 1);
    let listed = with(
        req.clone(),
        &json!({"entryAuditorMeta": hw(&[0; 32]), "entryAuditorUA": hw(&dave.ua()),
            "auditorKeyWords": bytes_words(&key_slot, &encode_point::<Bls12381>(&dave.y))}),
    );
    let rec = call("recoverTransfer", &listed, &alice).unwrap();
    assert_eq!(rec["entryRef"], out["entryRef"], "a listed auditor");
    let lie = with(
        req,
        &json!({"entryAuditorMeta": shared(0), "entryAuditorUA": hw(&[0; 32]), "auditorKeyWords": ep["auditorKeyWords0"]}),
    );
    assert!(
        state::prepare("recoverTransfer", &lie, &alice.y).is_ok(),
        "consistent words"
    );
    assert!(
        call("recoverTransfer", &lie, &alice).is_err(),
        "the recovery under the epoch-0 key fails"
    );
}

/// ABS-0008 (ABS-0014 items 12, 13): the `listed` rows, two entries of a listed auditor (the key `m/12381/60/0/8`, disabled
/// since) on the token created with bit 32 whose shared auditor is another. The recorded auditor reads its legs; every record that does not name this reader, or names nobody or two, is
/// refused by `prepare`, before the key.
#[test]
fn a_listed_auditor_reads_the_entries_recorded_to_it() {
    let rows = rows();
    let ep = &rows["epochs"];
    let (listed, shared, alice) = (key("auditor"), key("dave"), key("alice"));
    let zero = json!(hw(&[0; 32]));
    let words = |e: &Value| {
        json!({"modes": ep["modes"], "entryAuditorMeta": e["entryAuditorMeta"],
        "entryAuditorUA": e["entryAuditorUA"], "auditorKeyWords": ep["auditorKeyWordsListed"]})
    };
    let at = |k: &K, e: &Value| {
        with(
            with(entry_req(&rows, k, e), &words(e)),
            &json!({"token": ep["token"]}),
        )
    };
    let mut legs = 0;
    for e in ep["listed"].as_array().unwrap() {
        let name = &e["name"];
        assert_eq!(e["entryAuditorUA"], json!(hw(&listed.ua())), "{name}");
        for j in 0..e["to"].as_array().unwrap().len() {
            let open = |k: &K| with(at(k, e), &json!({"kind": "auditor", "index": j}));
            let out = call("openDisclosure", &open(&listed), &listed).unwrap();
            assert_eq!(out["amount"], e["amounts"][j].as_u64().unwrap().to_string());
            refused(
                "the shared auditor",
                "openDisclosure",
                &open(&shared),
                &shared,
            );
            legs += 1;
            for (what, x) in [
                ("no meta word", json!({"entryAuditorMeta": null})),
                ("no UA word", json!({"entryAuditorUA": null})),
                ("no modes word", json!({"modes": null})),
                (
                    "both words absent",
                    json!({"entryAuditorMeta": zero, "entryAuditorUA": zero}),
                ),
                (
                    "both absent, the shared key of epoch 0 (the same key)",
                    json!({"entryAuditorMeta": zero, "entryAuditorUA": zero, "auditorKeyWords": ep["auditorKeyWords0"]}),
                ),
                (
                    "the UA word absent, shared = 0",
                    json!({"entryAuditorMeta": format!("0x{:064x}", 1u64 << 32), "entryAuditorUA": zero,
                        "auditorKeyWords": ep["auditorKeyWords0"]}),
                ),
                (
                    "the UA word and shared = 1",
                    json!({"entryAuditorMeta": format!("0x{:064x}", 1u64 << 40)}),
                ),
                (
                    "a listed auditor's epoch",
                    json!({"entryAuditorMeta": format!("0x{:064x}", 1)}),
                ),
                (
                    "a byte outside the meta word's fields",
                    json!({"entryAuditorMeta": format!("0x{:064x}", 1u64 << 48)}),
                ),
                (
                    "another recorded auditor",
                    json!({"entryAuditorUA": hw(&shared.ua())}),
                ),
                (
                    "the shared auditor's key slot",
                    json!({"auditorKeyWords": ep["auditorKeyWords0"]}),
                ),
                ("a token without a list", json!({"modes": rows["modes"]})),
            ] {
                refused(what, "openDisclosure", &with(open(&listed), &x), &listed);
            }
            // the slot of this auditor's entry with another key in it: `toUA` of the key is not the recorded auditor
            let slot = |w: &Value| -> [u8; 32] { h(&w[0]["slot"]).try_into().unwrap() };
            let other = bytes_words(
                &slot(&ep["auditorKeyWordsListed"]),
                &encode_point::<Bls12381>(&shared.y),
            );
            refused(
                "another key in the list entry",
                "openDisclosure",
                &with(open(&shared), &json!({"auditorKeyWords": other})),
                &shared,
            );
        }
        assert!(
            state::prepare("recoverTransfer", &at(&alice, e), &alice.y).is_ok(),
            "{name}: the sender's own entry"
        );
    }
    assert_eq!(legs, 3);
    // a token without a list: a UA word or the bit names somebody the token cannot
    let e = &rows["entries"][0];
    let aud = key("auditor");
    let good = with(
        with(entry_req(&rows, &aud, e), &aud_words(&rows, e)),
        &json!({"kind": "auditor", "index": 0}),
    );
    assert!(call("openDisclosure", &good, &aud).is_ok(), "the control");
    let flag = json!({"entryAuditorMeta": format!("0x{:064x}", 2u64 << 32)});
    assert!(
        call("openDisclosure", &with(good.clone(), &flag), &aud).is_ok(),
        "a flag alone"
    );
    for x in [
        json!({"entryAuditorUA": hw(&aud.ua())}),
        json!({"entryAuditorMeta": format!("0x{:064x}", 1u64 << 40)}),
        json!({"entryAuditorUA": null}),
        json!({"entryAuditorMeta": null}),
    ] {
        refused("no list", "openDisclosure", &with(good.clone(), &x), &aud);
    }
    // an entry without the copy records nothing
    let e = &rows["entries"][2];
    let own = with(entry_req(&rows, &alice, e), &aud_words(&rows, e));
    assert!(
        state::prepare("recoverTransfer", &own, &alice.y).is_ok(),
        "the control"
    );
    let some = json!({"entryAuditorMeta": format!("0x{:064x}", 1u64 << 32)});
    refused("no copy", "recoverTransfer", &with(own, &some), &alice);
}

/// ABS-0001: a payment over words names the auditor of its copy; the statement binds it (ABS-0011).
#[test]
fn a_debit_with_the_copy_names_its_auditor() {
    let rows = rows();
    let (alice, bob) = (key("alice"), key("bob"));
    let v = with(
        acct_req(&rows, &alice, &rows["accounts"][0]),
        &json!({"validUntilBlock": 1000, "yTo": hw(&encode_point::<Bls12381>(&bob.y)), "amount": 1}),
    );
    let good = with(v.clone(), &named(&rows["auditorY"]));
    call("proveTransfer", &good, &alice).unwrap();
    call("proveTransfer", &v, &alice).unwrap();
    let bare = with(v, &json!({"yAud": rows["auditorY"]}));
    refused("no auditor named", "proveTransfer", &bare, &alice);
    let zero = with(good, &json!({"auditorUA": hw(&[0; 32])}));
    refused("the UA 0 named", "proveTransfer", &zero, &alice);
}
