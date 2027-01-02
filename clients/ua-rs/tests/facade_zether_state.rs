// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ua-rs-sign T14b (ARCH-POS-0013; spec no-decryption-oracle §4.3, §4.7, §5): the Zether facade on raw storage words. A
//! decrypting command takes a named location and the raw words a reading layer read; zether-prover's `state` checks the
//! family and `psid`, parses the words by the pinned layout (T19c's `scaas.zether`, compared here with the pin the forge rows
//! carry), binds the leg and the role to the handle's `Y`, rebuilds the ciphertexts as `ZetherLib` and only then is the key
//! used. Here, over the forge rows (`smartcontracts/vectors/zether/state.json`, `ua-mtx-merge`
//! `test/zether/ZetherStateVectors.t.sol`, real proofs; the holders are zether-prover's `r33_keys.json` keys): balances,
//! pending balances and the cache check equal the contract's plaintexts; the receiver's and the auditor's openings verify;
//! debits over the rebuilt words verify; every location, word and role negative is refused with one status and (feature
//! `vectors`) the key unused; consistent fabricated words are decrypted (the residual control: authenticity is the reading
//! layer's duty, spec §4.12). UNAUDITED.
use scaas_ua::facade::zether::{ZetherKey, COMMANDS};
use scaas_ua::facade::zether_second::SecondAmount;
use scaas_ua::wallet::{Error, PoolAmount, PoolPages, PoolSpendRecord, RecoverInput, Wallet};
use serde_json::{json, Value};
use zether_prover::curve::{decode_point, encode_point, Bls12381, G};
use zether_prover::schnorr::{verify_opening, Entry, OpeningKind};

type Word = [u8; 32];

fn unlock() {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
}

fn read(path: &str) -> Value {
    let p = format!("{}/../{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("{p}"))).unwrap()
}

fn rows() -> Value {
    read("../smartcontracts/vectors/zether/state.json")
}

fn h(v: &Value) -> Vec<u8> {
    hex::decode(&v.as_str().unwrap()[2..]).unwrap()
}

fn hw(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

/// zether-prover's vector wallet (r33_keys.json): alice `m/12381/60/0/7`, bob `/1/7`, dave `/1/8`, the auditor `/0/8`.
fn wallet() -> Wallet {
    let r = read("zether-prover/vectors/r33_keys.json");
    Wallet::from_mnemonic(
        r["mnemonic"].as_str().unwrap(),
        r["passphrase"].as_str().unwrap(),
    )
    .unwrap()
}

fn handle(w: &Wallet, name: &str) -> ZetherKey {
    let (a, u) = match name {
        "alice" => (0, 7),
        "bob" => (1, 7),
        "dave" => (1, 8),
        _ => (0, 8),
    };
    w.zether_key(60, a, u).unwrap()
}

fn call(k: &ZetherKey, cmd: &str, v: &Value) -> Result<Value, Error> {
    k.call(cmd, v.to_string().as_bytes())
        .map(|s| serde_json::from_str(&s).unwrap())
}

fn key_uses() -> usize {
    #[cfg(feature = "vectors")]
    return scaas_ua::facade::zether::vectors_key_uses();
    #[cfg(not(feature = "vectors"))]
    0
}

/// `req` refused with `Argument`, the key unused (feature `vectors`: the key-use counter).
fn refused(what: &str, k: &ZetherKey, cmd: &str, req: &Value) {
    let before = key_uses();
    assert_eq!(call(k, cmd, req).err(), Some(Error::Argument), "{what}");
    assert_eq!(key_uses(), before, "{what}: the key unused");
}

fn with(mut v: Value, extra: Value) -> Value {
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    v
}

fn base(rows: &Value, k: &ZetherKey) -> Value {
    json!({"family": "evm", "chainId": rows["chainId"], "chainUid": rows["chainUid"], "token": rows["token"], "block": rows["block"],
        "psid": rows["psid"], "ua": hw(&k.ua())})
}

fn acct(rows: &Value, k: &ZetherKey, a: &Value) -> Value {
    with(
        base(rows, k),
        json!({"account": a["account"], "accountData": a["accountData"]}),
    )
}

fn entry(rows: &Value, k: &ZetherKey, e: &Value) -> Value {
    let mut v = with(
        base(rows, k),
        json!({"fromUA": e["fromUA"], "sendCounter": e["sendCounter"], "entryWords": e["entryWords"],
        "entryPtr": e["entryPtr"], "tableBits": 18, "boundBits": 20,
        "entrySecondAuditor": format!("0x{}", "00".repeat(32)), "entrySecondAuditorMeta": format!("0x{}", "00".repeat(32))}),
    );
    for f in ["blob", "memoWords"] {
        if !e[f].is_null() {
            v[f] = e[f].clone();
        }
    }
    v
}

/// The words of an entry's auditor key (CTR-ZTH-0095): `modes`, the entry's two auditor words (ABS-0008), the key words of its
/// epoch (the main token's only epoch, 0: the current key).
fn aud_words(rows: &Value, e: &Value) -> Value {
    json!({"modes": rows["modes"], "entryAuditorMeta": e["entryAuditorMeta"], "entryAuditorUA": e["entryAuditorUA"], "auditorKeyWords": rows["auditorKeyWords"]})
}

fn row<'a>(rows: &'a Value, name: &str) -> &'a Value {
    rows["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"].as_str().unwrap().starts_with(name))
        .unwrap()
}

const BSGS: &str = r#"{"tableBits": 18, "boundBits": 20}"#;

#[test]
fn the_parser_is_the_pin_of_the_rows() {
    let l = &rows()["layout"];
    assert_eq!(h(&l["root"]), zether_prover::state::ROOT);
    let labels: Vec<&str> = l["labels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    for (label, slot, inner, byte, width) in zether_prover::state::LAYOUT {
        let i = labels
            .iter()
            .position(|x| x == label)
            .unwrap_or_else(|| panic!("{label}"));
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
fn balances_from_the_words() {
    unlock();
    let (rows, w) = (rows(), wallet());
    let bsgs: Value = serde_json::from_str(BSGS).unwrap();
    for name in ["alice", "bob", "dave"] {
        let (a, k) = (row(&rows, name), handle(&w, name));
        let v = acct(&rows, &k, a);
        let b = call(&k, "balance", &with(v.clone(), bsgs.clone())).unwrap();
        assert_eq!(
            b["amount"],
            a["balance"].as_u64().unwrap().to_string(),
            "{name}"
        );
        assert_eq!(b["state"]["accSeq"], a["view"]["accSeq"], "{name}");
        assert_eq!(
            b["state"]["sendCounter"], a["view"]["sendCounter"],
            "{name}"
        );
        let p = call(&k, "pendingBalance", &with(v.clone(), bsgs.clone())).unwrap();
        assert_eq!(
            p["amount"],
            a["pending"].as_u64().unwrap().to_string(),
            "{name}"
        );
        let bal = a["balance"].as_u64().unwrap();
        // T15l (Fable P3-1): the holder's sealed box, never a plain number
        let seq = a["view"]["accSeq"].as_u64().unwrap();
        let bx = |b: u64, s: u64| with(v.clone(), json!({"cacheBox": cache_box(&k, &rows, b, s)}));
        assert_eq!(
            call(&k, "checkBalance", &bx(bal, seq)).unwrap()["ok"],
            true,
            "{name}"
        );
        assert_eq!(
            call(&k, "checkBalance", &bx(bal + 1, seq)).unwrap()["ok"],
            false,
            "{name}"
        );
        assert_eq!(
            call(&k, "checkBalance", &bx(bal, seq + 1)).unwrap()["ok"],
            false,
            "{name}: a stale entry"
        );
        refused(
            &format!("{name}: a plain number"),
            &k,
            "checkBalance",
            &with(v.clone(), json!({"balance": bal})),
        );
        let other = handle(&w, if name == "alice" { "bob" } else { "alice" });
        let foreign = with(
            v.clone(),
            json!({"cacheBox": cache_box(&other, &rows, bal, seq)}),
        );
        assert_eq!(
            call(&k, "checkBalance", &foreign).err(),
            Some(Error::Argument),
            "{name}: another key's box"
        );
    }
    // KeyRevoked after lock: the handle's status, not the words'
    let k = handle(&w, "alice");
    let v = with(acct(&rows, &k, row(&rows, "alice")), bsgs);
    w.lock();
    assert_eq!(call(&k, "balance", &v).err(), Some(Error::KeyRevoked));
}

#[test]
fn openings_for_the_receiver_and_the_auditor_verify() {
    unlock();
    let (rows, w) = (rows(), wallet());
    let (bob, aud) = (handle(&w, "bob"), handle(&w, "auditor"));
    let mut opened = (0, 0);
    for e in rows["entries"].as_array().unwrap() {
        for (j, ua) in e["to"].as_array().unwrap().iter().enumerate() {
            let cts = h(&e["view"]["legs"][j]["ciphertext"]);
            let pt = |i: usize| decode_point::<Bls12381>(&cts[128 * i..128 * (i + 1)]).unwrap();
            let leg = |y_a| Entry {
                chain_id: rows["chainId"].as_u64().unwrap(),
                chain_uid: h(&rows["chainUid"]).try_into().unwrap(),
                token: h(&rows["token"]).try_into().unwrap(),
                entry_ref: h(&e["entryRef"]).try_into().unwrap(),
                index: j as u64,
                y_t: decode_point::<Bls12381>(&h(&e["view"]["legs"][j]["Yt"])).unwrap(),
                c_out: pt(0),
                d_out: pt(1),
                y_a,
                c_aud: pt(2),
                d_aud: pt(3),
            };
            let amount = e["amounts"][j].as_u64().unwrap();
            if h(ua) == bob.ua() {
                let o = call(
                    &bob,
                    "openDisclosure",
                    &with(
                        entry(&rows, &bob, e),
                        json!({"kind": "receiver", "index": j}),
                    ),
                )
                .unwrap();
                assert_eq!(o["amount"], amount.to_string());
                verify_opening(
                    &leg(G::default()),
                    amount,
                    OpeningKind::ReceiverX,
                    &h(&o["opening"]),
                )
                .unwrap();
                opened.0 += 1;
            }
            if pt(2) != G::default() {
                let v = with(
                    with(entry(&rows, &aud, e), aud_words(&rows, e)),
                    json!({"kind": "auditor", "index": j}),
                );
                let o = call(&aud, "openDisclosure", &v).unwrap();
                assert_eq!(o["amount"], amount.to_string());
                let y_a = decode_point::<Bls12381>(&h(&rows["auditorY"])).unwrap();
                verify_opening(&leg(y_a), amount, OpeningKind::Auditor, &h(&o["opening"])).unwrap();
                opened.1 += 1;
            }
        }
    }
    assert_eq!(opened, (3, 3), "bob's three legs, the three audited legs");
}

/// ABS-0016, ZTX-0032: the auditor's read of a whole entry over the forge rows, ordinary and taxed, to the shared auditor and to
/// a listed one: the amounts paid, the recorded auditor and the tax record's public parts, with one use of the key and no
/// opening beside them. A refused row leaves the key unused, and the row it differs from is accepted.
#[test]
fn auditor_read_answers_or_refuses_its_rows() {
    unlock();
    let (rows, w) = (rows(), wallet());
    let by = |r: &Value| handle(&w, r["key"].as_str().unwrap());
    let accepted = rows["auditorRead"].as_array().unwrap();
    for r in accepted {
        let before = key_uses();
        let o = call(&by(r), "auditorRead", &r["request"]).unwrap();
        assert_eq!(o, r["answer"], "{}", r["name"]);
        if cfg!(feature = "vectors") {
            assert_eq!(key_uses(), before + 1);
        }
    }
    let taxed = |r: &&Value| !r["answer"]["tax"].is_null();
    let listed = |r: &&Value| r["answer"]["auditor"]["epoch"].is_null();
    assert_eq!(accepted.iter().filter(taxed).count(), 4);
    assert_eq!(accepted.iter().filter(listed).count(), 4);
    let refusals = rows["auditorReadRefused"].as_array().unwrap();
    assert_eq!(refusals.len(), 8);
    for r in refusals {
        assert!(accepted.iter().any(|a| a["name"] == r["twin"]), "its twin");
        assert_eq!(r["error"], "UAArgument");
        let what = r["name"].as_str().unwrap();
        refused(what, &by(r), "auditorRead", &r["request"]);
    }
}

/// What the handle learns of the row `r` of `state_second_auditor.json`, in the row's own fields: C by its reader, the token's auditor
/// by `auditorRead`, the payee of a pool payout by the recovery, over the spend word the token stored (`spends`).
fn second_row(rows: &Value, w: &Wallet, r: &Value) -> Result<Value, Error> {
    let (k, req) = (handle(w, r["key"].as_str().unwrap()), &r["request"]);
    match r["cmd"].as_str().unwrap() {
        "secondAuditorRead" => {
            let o = k.read_second_auditor(req.to_string().as_bytes())?;
            let legs = o.legs.iter().map(|(ua, a)| match a {
                SecondAmount::Value(a) => json!({"toUA": hw(ua), "amount": a.to_string()}),
                SecondAmount::AboveBound => panic!("under the bound"),
            });
            let payer = o
                .payer
                .map(|(ua, n)| json!({"ua": hw(&ua), "sendCounter": n}));
            assert_eq!(o.location_as_given, payer.is_none(), "{}", r["name"]);
            Ok(
                json!({"entryRef": hw(&o.entry_ref), "landedBlock": o.landed_block, "payId": hw(&o.pay_id),
                "payer": payer, "legs": legs.collect::<Vec<_>>()}),
            )
        }
        "auditorRead" => call(&k, "auditorRead", req),
        _ => {
            let word = |v: &Value| -> Word { h(v).try_into().unwrap() };
            let mut spends = rows["spends"].as_array().unwrap().iter();
            let s = spends.find(|s| s["nf"] == req["nf"]).unwrap();
            let spends = [PoolSpendRecord {
                nf: word(&s["nf"]),
                record: word(&s["nullifierWords"][0]["word"]),
                w_memo: [0; 32],
                second: None,
            }];
            let (uid, token) = (word(&rows["chainUid"]), h(&rows["token"]));
            let own = w.zether_pool_spend(k.ua(), uid, token.try_into().unwrap());
            let (y, leaves) = (k.y(), [[0u8; 32]; 2]);
            let input = RecoverInput {
                creator: false,
                group: false,
                pages: PoolPages {
                    start: 0,
                    leaves: &leaves,
                    next_index: 2,
                    deliveries: &[],
                },
                words: &[],
                delivery_first: Some(0),
                delivery_count: Some(0),
                deposits: &[],
                spends: &spends,
                public_nonce_first: 0,
                public_nonces: 0,
                transfers: &[],
                credits: std::slice::from_ref(req),
                zether_y: Some(&y),
                versions: &[],
                entries: &[],
            };
            let o = own.unwrap().pool_recover(&input, Some(&k))?;
            let (nf, amount) = match (o.credits.as_slice(), o.taxed.as_slice()) {
                ([c], []) => (c.nf, c.w),
                ([], [c]) => (c.nf, c.amount),
                _ => panic!("one credit"),
            };
            let PoolAmount::Value(v) = amount else {
                panic!("under the bound")
            };
            Ok(json!({"nf": hw(&nf), "amount": v.to_string()}))
        }
    }
}

/// SAU-0038, SAU-0039: a payment with a second auditor in the words the token stored, in every form, by each of its readers: C's
/// read, the token's auditor's and the payee's, with one use of the key. A refused row leaves the key unused.
#[test]
fn second_auditor_reads_answer_or_refuse_their_rows() {
    unlock();
    let w = wallet();
    let rows = read("../smartcontracts/vectors/zether/state_second_auditor.json");
    let accepted = rows["reads"].as_array().unwrap();
    for r in accepted {
        let before = key_uses();
        let got = second_row(&rows, &w, r).unwrap();
        for (field, v) in got.as_object().unwrap() {
            assert_eq!(v, &r["answer"][field], "{}: {field}", r["name"]);
        }
        if cfg!(feature = "vectors") {
            assert_eq!(key_uses(), before + 1, "{}", r["name"]);
        }
    }
    let of = |c: &str| accepted.iter().filter(|r| r["cmd"] == c).count();
    let n = [
        "secondAuditorRead",
        "auditorRead",
        "poolCredit",
        "poolTaxed",
    ]
    .map(of);
    assert_eq!(n, [8, 2, 2, 2]);
    let refusals = rows["refused"].as_array().unwrap();
    assert_eq!(refusals.len(), 22);
    for r in refusals {
        assert_eq!(r["error"], "UAArgument");
        let twin = accepted.iter().find(|a| a["name"] == r["twin"]).unwrap();
        assert_eq!(twin["cmd"], r["cmd"], "{}", r["name"]);
        let before = key_uses();
        let got = second_row(&rows, &w, r).err();
        assert_eq!(got, Some(Error::Argument), "{}", r["name"]);
        assert_eq!(key_uses(), before, "{}: the key unused", r["name"]);
    }
}

/// ABS-0016: a leg above the caller's bound is reported beside the ones that open, and has no amount.
#[test]
fn auditor_read_reports_a_leg_above_the_bound() {
    unlock();
    let (rows, w) = (rows(), wallet());
    let r = rows["auditorRead"].as_array().unwrap();
    let r = r.iter().find(|r| !r["answer"]["tax"].is_null()).unwrap();
    let low = with(r["request"].clone(), json!({"boundBits": 9})); // the net is 1000
    let o = call(&handle(&w, "auditor"), "auditorRead", &low).unwrap();
    let mut want = r["answer"].clone();
    want["legs"][0] = json!({"toUA": want["legs"][0]["toUA"], "aboveBound": true});
    assert_eq!(o, want);
}

/// The holder's sealed balance-cache box (`seal_balance_cache`) of its one entry `<UA>:<token>` (T15l, Fable P3-1).
fn cache_box(k: &ZetherKey, rows: &Value, balance: u64, acc_seq: u64) -> Value {
    let id = format!(
        "{}:{}",
        hw(&k.ua()),
        rows["token"].as_str().unwrap().to_lowercase()
    );
    let entries = json!({ id: {"balance": balance.to_string(), "accSeq": acc_seq} });
    serde_json::from_str(
        &k.seal_balance_cache(entries.to_string().as_bytes())
            .unwrap(),
    )
    .unwrap()
}

fn verified(cmd: &str, out: &Value) -> bool {
    let r = zether_prover::api::call(
        cmd,
        &json!({"curve": "bls12381", "statement": out["statement"], "proof": out["proof"]})
            .to_string(),
    );
    serde_json::from_str::<Value>(&r.unwrap()).unwrap()["ok"] == true
}

#[test]
fn debits_over_the_words_verify() {
    unlock();
    let (rows, w) = (rows(), wallet());
    let (alice, bob) = (handle(&w, "alice"), handle(&w, "bob"));
    let y_bob = hw(&bob.y());
    let v = with(
        acct(&rows, &alice, row(&rows, "alice")),
        json!({"validUntilBlock": 1000, "yAud": rows["auditorY"], "auditorUA": hw(&handle(&w, "auditor").ua()),
            "auditorCheck": 0}),
    );
    let seq = row(&rows, "alice")["view"]["accSeq"].as_u64().unwrap();
    let bx = |b: u64| cache_box(&alice, &rows, b, seq);
    let t = call(
        &alice,
        "proveTransfer",
        &with(
            v.clone(),
            json!({"yTo": y_bob, "amount": 10, "cacheBox": bx(843)}),
        ),
    )
    .unwrap();
    assert!(verified("verifyTransfer", &t));
    refused(
        "a plain balance hint",
        &alice,
        "proveTransfer",
        &with(
            v.clone(),
            json!({"yTo": y_bob, "amount": 10, "balance": 843}),
        ),
    );
    let t = call(
        &alice,
        "proveTransfer",
        &with(
            v.clone(),
            json!({"yTo": y_bob, "amount": 10, "tableBits": 18, "boundBits": 20}),
        ),
    )
    .unwrap();
    assert!(
        verified("verifyTransfer", &t),
        "the balance by BSGS of the rebuilt acc"
    );
    assert_eq!(
        call(
            &alice,
            "proveTransfer",
            &with(
                v.clone(),
                json!({"yTo": y_bob, "amount": 10, "cacheBox": bx(842)})
            )
        )
        .err(),
        Some(Error::Argument),
        "a balance hint that is not the rebuilt acc's"
    );
    let m = call(
        &alice,
        "proveTransferMulti",
        &with(
            v.clone(),
            json!({"mode": "compact", "recipients": [{"yTo": y_bob, "amount": 4}]}),
        ),
    )
    .unwrap();
    assert!(verified("verifyTransferMulti", &m));
    let mut b = with(
        v,
        json!({"amount": 5, "recipient": "0x00000000000000000000000000000000000b0c00", "cacheBox": bx(843)}),
    );
    for f in ["yAud", "auditorUA", "auditorCheck"] {
        b.as_object_mut().unwrap().remove(f);
    }
    assert!(verified(
        "verifyBurn",
        &call(&alice, "proveBurn", &b).unwrap()
    ));
}

/// Two debits of one request through the product's door: every form draws anew, so no point and no word of one proof is in the
/// other. A burn has no salt: its statement is the same, and the nonces are all that differ.
#[test]
fn two_debits_of_one_request_share_no_nonce() {
    unlock();
    let (rows, w) = (rows(), wallet());
    let (alice, bob) = (handle(&w, "alice"), handle(&w, "bob"));
    let seq = row(&rows, "alice")["view"]["accSeq"].as_u64().unwrap();
    let v = with(
        acct(&rows, &alice, row(&rows, "alice")),
        json!({"validUntilBlock": 1000, "cacheBox": cache_box(&alice, &rows, 843, seq)}),
    );
    let audited = with(
        v.clone(),
        json!({"yAud": rows["auditorY"], "auditorUA": hw(&handle(&w, "auditor").ua()), "auditorCheck": 0}),
    );
    let y_bob = hw(&bob.y());
    for (cmd, verify, req) in [
        (
            "proveTransfer",
            "verifyTransfer",
            with(audited.clone(), json!({"yTo": y_bob, "amount": 10})),
        ),
        (
            "proveTransferMulti",
            "verifyTransferMulti",
            with(
                audited,
                json!({"mode": "compact", "recipients": [{"yTo": y_bob, "amount": 4}]}),
            ),
        ),
        (
            "proveBurn",
            "verifyBurn",
            with(
                v,
                json!({"amount": 5, "recipient": "0x00000000000000000000000000000000000b0c00"}),
            ),
        ),
    ] {
        let [a, b] = [(); 2].map(|()| call(&alice, cmd, &req).unwrap());
        assert!(verified(verify, &a) && verified(verify, &b), "{cmd}");
        let same = a["statement"] == b["statement"];
        assert_eq!(same, cmd == "proveBurn", "{cmd}: the salts of two debits");
        let (x, y) = (h(&a["proof"]), h(&b["proof"]));
        assert_eq!(x.len(), y.len());
        for (i, (x, y)) in x.chunks(128).zip(y.chunks(128)).enumerate() {
            assert_ne!(x, y, "{cmd}: part {i} of two proofs repeated");
        }
    }
}

#[test]
fn location_word_and_role_negatives_are_refused_with_the_key_unused() {
    unlock();
    let (rows, w) = (rows(), wallet());
    let (alice, bob, aud) = (
        handle(&w, "alice"),
        handle(&w, "bob"),
        handle(&w, "auditor"),
    );
    let a = row(&rows, "alice");
    let v = acct(&rows, &alice, a);
    let bx =
        json!({"cacheBox": cache_box(&alice, &rows, 843, a["view"]["accSeq"].as_u64().unwrap())});
    assert_eq!(
        call(&alice, "checkBalance", &with(v.clone(), bx.clone())).unwrap()["ok"],
        true,
        "positive control"
    );
    let chk = |x: Value| with(with(v.clone(), bx.clone()), x);
    let mut swapped = a["accountData"].clone();
    let w0 = swapped[0]["word"].clone();
    swapped[0]["word"] = swapped[1]["word"].clone();
    swapped[1]["word"] = w0;
    let mut short = a["account"].clone();
    short.as_array_mut().unwrap().pop();
    let mut extra = a["accountData"].clone();
    extra
        .as_array_mut()
        .unwrap()
        .push(a["accountData"][0].clone());
    for (what, x) in [
        ("another family's words", chk(json!({"family": "soroban"}))),
        ("another psid", chk(json!({"psid": hw(&[0x11; 32])}))),
        (
            "another reader's ua",
            chk(json!({"ua": row(&rows, "bob")["ua"]})),
        ),
        (
            "bob's account words on alice's handle",
            with(acct(&rows, &alice, row(&rows, "bob")), bx.clone()),
        ),
        ("five account slots", chk(json!({"account": short}))),
        ("data words swapped", chk(json!({"accountData": swapped}))),
        ("an extra data word", chk(json!({"accountData": extra}))),
    ] {
        refused(what, &alice, "checkBalance", &x);
    }
    for (what, cmd, x) in [
        (
            "a raw acc",
            "checkBalance",
            json!({"acc": {"C": a["view"]["accC"], "D": a["view"]["accD"]}, "balance": 843}),
        ),
        (
            "a raw ct",
            "balance",
            json!({"ct": {"C": a["view"]["accC"], "D": a["view"]["accD"]}}),
        ),
        (
            "a raw acc in a debit",
            "proveTransfer",
            with(
                v.clone(),
                json!({"acc": {"C": a["view"]["accC"], "D": a["view"]["accD"]}}),
            ),
        ),
        (
            "a parsed sendCounter in a debit",
            "proveTransfer",
            with(v.clone(), json!({"sendCounter": 3})),
        ),
        (
            "a key object",
            "balance",
            with(v.clone(), json!({"key": {"x": "0x01"}})),
        ),
    ] {
        refused(what, &alice, cmd, &x);
    }
    let e = &rows["entries"][1]; // BUNDLE, audited, legs [bob, carol]
    let r = with(
        entry(&rows, &bob, e),
        json!({"kind": "receiver", "index": 0}),
    );
    assert!(call(&bob, "openDisclosure", &r).is_ok(), "positive control");
    let ra = with(
        with(entry(&rows, &aud, e), aud_words(&rows, e)),
        json!({"kind": "auditor", "index": 0}),
    );
    assert!(
        call(&aud, "openDisclosure", &ra).is_ok(),
        "positive control"
    );
    let m = rows["modes"].as_str().unwrap();
    let none = format!("{}00{}", &m[..22], &m[24..]);
    for (what, k, cmd, x) in [
        (
            "a foreign leg",
            &bob,
            "openDisclosure",
            with(r.clone(), json!({"index": 1})),
        ),
        (
            "a leg outside the entry",
            &bob,
            "openDisclosure",
            with(r.clone(), json!({"index": 2})),
        ),
        (
            "a sendCounter that does not recompute to these words",
            &bob,
            "openDisclosure",
            with(r.clone(), json!({"sendCounter": 2})),
        ),
        (
            "a receiver read on the auditor handle",
            &aud,
            "openDisclosure",
            with(ra.clone(), json!({"kind": "receiver"})),
        ),
        (
            "an auditor read on a receiver handle",
            &bob,
            "openDisclosure",
            with(ra.clone(), json!({"ua": hw(&bob.ua())})),
        ),
        (
            "an auditor read with auditorMode NONE",
            &aud,
            "openDisclosure",
            with(ra.clone(), json!({"modes": none})),
        ),
        (
            "an auditor read of a leg without a copy",
            &aud,
            "openDisclosure",
            with(
                with(
                    entry(&rows, &aud, &rows["entries"][2]),
                    aud_words(&rows, &rows["entries"][2]),
                ),
                json!({"kind": "auditor", "index": 1}),
            ),
        ),
        (
            "a recipient's recovery of the sender's entry",
            &bob,
            "recoverTransfer",
            with(entry(&rows, &bob, e), aud_words(&rows, e)),
        ),
        (
            "a raw entry",
            &bob,
            "openDisclosure",
            with(r.clone(), json!({"entry": e["view"]["transferEntry"]})),
        ),
        (
            "an amount from the caller",
            &bob,
            "openDisclosure",
            with(r.clone(), json!({"amount": 30})),
        ),
    ] {
        refused(what, k, cmd, &x);
    }
    assert!(COMMANDS.contains(&"openDisclosure"));
}

/// The residual (spec §4.12, §5): `ua-rs` cannot tell chain state from consistent fabricated words. A ciphertext the caller
/// chose, wrapped as the words of the handle's own account, is decrypted: whether words are real chain state of a catalogued
/// token is the reading layer's duty (R1–R7).
#[test]
fn residual_control_consistent_fabricated_words_are_decrypted() {
    unlock();
    let (rows, w) = (rows(), wallet());
    let alice = handle(&w, "alice");
    let y = decode_point::<Bls12381>(&alice.y()).unwrap();
    let ct =
        zether_prover::elgamal::encrypt(&y, 5, &zether_prover::curve::Fr::<Bls12381>::from(9u64))
            .unwrap();
    let kk = zether_prover::curve::keccak256;
    let add = |a: &[u8; 32], i: u8| {
        let mut o = *a;
        let (s, c) = o[31].overflowing_add(i);
        o[31] = s;
        assert!(!c);
        o
    };
    let base = kk(&[alice.ua(), add(&zether_prover::state::ROOT, 8)].concat());
    let mut len = [0u8; 32];
    len[30..].copy_from_slice(&257u16.to_be_bytes());
    let mut data = vec![];
    for (i, p) in [ct.c, ct.d].iter().enumerate() {
        let d = kk(&add(&base, i as u8));
        for (j, c) in encode_point::<Bls12381>(p).chunks(32).enumerate() {
            let mut s = d;
            s[31] = s[31].wrapping_add(j as u8); // the four data slots: no carry out of the last byte in this row
            assert!(s[31] >= d[31]);
            data.push(json!({"slot": hw(&s), "word": hw(c)}));
        }
    }
    let zero = hw(&[0; 32]);
    let v = with(
        self::base(&rows, &alice),
        json!({"account": [hw(&len), hw(&len), zero, zero, zero, zero], "accountData": data,
        "tableBits": 18, "boundBits": 20}),
    );
    assert_eq!(call(&alice, "balance", &v).unwrap()["amount"], "5");
}

/// Set-auditor A3 (CTR-ZTH-0095, spec §9, T11) over the `epochs` rows (the auditor `m/12381/60/0/8` replaced by `/1/8`): each
/// handle opens the audited legs of its own epoch, and the old auditor's handle refuses an epoch-1 entry, the new one an
/// epoch-0 entry, with `Argument` and the key unused (feature `vectors`), before any decryption.
#[test]
fn auditor_handles_read_their_own_epoch_only() {
    unlock();
    let (rows, w) = (rows(), wallet());
    let ep = &rows["epochs"];
    let (old, new) = (handle(&w, "auditor"), handle(&w, "dave"));
    let keys = |epoch: u64| {
        if epoch == 0 {
            ep["auditorKeyWords0"].clone()
        } else {
            ep["auditorKeyWords"].clone()
        }
    };
    let mut opened = [0usize; 2];
    for (i, e) in ep["entries"].as_array().unwrap().iter().enumerate() {
        let epoch = ep["entryEpochs"][i].as_u64().unwrap();
        let (mine, other) = if epoch == 0 {
            (&old, &new)
        } else {
            (&new, &old)
        };
        for j in 0..e["to"].as_array().unwrap().len() {
            let v = |k: &ZetherKey| {
                with(
                    with(
                        entry(&rows, k, e),
                        json!({"token": ep["token"], "kind": "auditor", "index": j}),
                    ),
                    json!({"modes": ep["modes"], "entryAuditorMeta": e["entryAuditorMeta"], "entryAuditorUA": e["entryAuditorUA"], "auditorKeyWords": keys(epoch)}),
                )
            };
            let o = call(mine, "openDisclosure", &v(mine)).unwrap();
            assert_eq!(
                o["amount"],
                e["amounts"][j].as_u64().unwrap().to_string(),
                "{} leg {j}",
                e["name"]
            );
            refused(
                "the other epoch's auditor handle",
                other,
                "openDisclosure",
                &v(other),
            );
            opened[epoch as usize] += 1;
        }
    }
    assert_eq!(opened, [1, 3]);
    // ABS-0008: a listed auditor's entries, its key at its list entry, for its handle alone and not the shared one's
    for e in ep["listed"].as_array().unwrap() {
        let v = |k: &ZetherKey| {
            with(
                with(
                    entry(&rows, k, e),
                    json!({"token": ep["token"], "kind": "auditor", "index": 0}),
                ),
                json!({"modes": ep["modes"], "entryAuditorMeta": e["entryAuditorMeta"],
                    "entryAuditorUA": e["entryAuditorUA"], "auditorKeyWords": ep["auditorKeyWordsListed"]}),
            )
        };
        let o = call(&old, "openDisclosure", &v(&old)).unwrap();
        assert_eq!(o["amount"], e["amounts"][0].as_u64().unwrap().to_string());
        refused("the shared auditor", &new, "openDisclosure", &v(&new));
    }
}

/// ABS-0008 at the facade's door: a token created with an auditor list never has an entry read as "the shared auditor's" for
/// want of a word. Each case one change of an entry the handle opens (the control), refused with the key unused: a word not
/// supplied, both zero, the shared bit gone, a UA beside it; and on a token without a list, a UA or the bit. A UA whose key
/// is not the one supplied is refused too, for a listed entry.
#[test]
fn an_entry_that_names_no_auditor_or_two_is_refused() {
    unlock();
    let (rows, w) = (rows(), wallet());
    let ep = &rows["epochs"];
    let (old, new) = (handle(&w, "auditor"), handle(&w, "dave"));
    let zero = hw(&[0; 32]);
    let of = |k: &ZetherKey, e: &Value, words: &str| {
        with(
            with(
                entry(&rows, k, e),
                json!({"token": ep["token"], "kind": "auditor", "index": 0}),
            ),
            json!({"modes": ep["modes"], "entryAuditorMeta": e["entryAuditorMeta"],
                "entryAuditorUA": e["entryAuditorUA"], "auditorKeyWords": ep[words]}),
        )
    };
    let bit = |w: &Value, byte: usize, to: u8| {
        let mut b = h(w);
        b[31 - byte] = to;
        json!(hw(&b))
    };
    let one = |k: &ZetherKey, ok: &Value, what: &str, f: &str, to: Option<Value>| {
        assert!(call(k, "openDisclosure", ok).is_ok(), "{what}: control");
        let mut v = ok.clone();
        match to {
            Some(x) => v[f] = x,
            None => drop(v.as_object_mut().unwrap().remove(f)),
        }
        refused(what, k, "openDisclosure", &v);
    };
    // a shared entry of the current epoch
    let shared = of(&new, &ep["entries"][1], "auditorKeyWords");
    let meta = &shared["entryAuditorMeta"];
    let ua = json!(hw(&old.ua()));
    one(&new, &shared, "no meta word", "entryAuditorMeta", None);
    one(&new, &shared, "no UA word", "entryAuditorUA", None);
    let cases = [
        ("a zero answer", "entryAuditorMeta", json!(zero)),
        ("no shared bit", "entryAuditorMeta", bit(meta, 5, 0)),
        ("a UA beside it", "entryAuditorUA", ua),
        ("a token without a list", "modes", bit(&ep["modes"], 26, 0)),
    ];
    for (what, f, to) in cases {
        one(&new, &shared, what, f, Some(to));
    }
    // a listed entry
    let listed = of(&old, &ep["listed"][0], "auditorKeyWordsListed");
    let cases = [
        ("no UA", "entryAuditorUA", json!(zero)),
        (
            "the shared bit",
            "entryAuditorMeta",
            bit(&json!(zero), 5, 1),
        ),
        ("another listed UA", "entryAuditorUA", json!(hw(&new.ua()))),
        (
            "another key",
            "auditorKeyWords",
            ep["auditorKeyWords"].clone(),
        ),
    ];
    for (what, f, to) in cases {
        one(&old, &listed, what, f, Some(to));
    }
}

/// ABS-0011: a direct payment's statement carries the tagged word of its auditor and flag, a relayed one the envelope's; the
/// words are not to be asked for. An auditor whose UA is not the key's, a flag above 2, or a field without the copy is refused.
#[test]
fn a_payment_binds_the_auditor_it_names() {
    unlock();
    let (rows, w) = (rows(), wallet());
    let (alice, bob, aud) = (
        handle(&w, "alice"),
        handle(&w, "bob"),
        handle(&w, "auditor"),
    );
    let seq = row(&rows, "alice")["view"]["accSeq"].as_u64().unwrap();
    let v = with(
        acct(&rows, &alice, row(&rows, "alice")),
        json!({"validUntilBlock": 1000, "yAud": rows["auditorY"], "auditorUA": hw(&aud.ua()), "auditorCheck": 0,
            "yTo": hw(&bob.y()), "amount": 10, "cacheBox": cache_box(&alice, &rows, 843, seq)}),
    );
    let word = |v: &Value| {
        let t = call(&alice, "proveTransfer", v).unwrap();
        assert!(verified("verifyTransfer", &t));
        // the header after the version tag: word 6
        h(&t["statement"])[6 * 32..7 * 32].to_vec()
    };
    let tagged = |check: u8| {
        let mut flag = [0u8; 32];
        flag[31] = check;
        let tag = scaas_ua::keccak256(b"SCAAS-ZETHER-AUDITOR-V1");
        scaas_ua::keccak256(&[tag, aud.ua(), flag].concat()).to_vec()
    };
    assert_eq!(word(&v), tagged(0));
    assert_eq!(
        word(&with(v.clone(), json!({"auditorCheck": 2}))),
        tagged(2)
    );
    let relayed = with(v.clone(), json!({"envelopeBinding": hw(&[7; 32])}));
    assert_eq!(word(&relayed), [7; 32], "relayed: the envelope's");
    let mut bare = v.clone();
    for f in ["yAud", "auditorUA", "auditorCheck"] {
        bare.as_object_mut().unwrap().remove(f);
    }
    for (what, x) in [
        (
            "another UA",
            with(v.clone(), json!({"auditorUA": hw(&bob.ua())})),
        ),
        ("no UA", with(v.clone(), json!({"auditorUA": hw(&[0; 32])}))),
        ("a flag of 3", with(v.clone(), json!({"auditorCheck": 3}))),
        (
            "the word asked for",
            with(v.clone(), json!({"unwrapBinding": hw(&tagged(0))})),
        ),
        ("no copy", with(bare, json!({"auditorUA": hw(&aud.ua())}))),
    ] {
        let got = call(&alice, "proveTransfer", &x).err();
        assert_eq!(got, Some(Error::Argument), "{what}");
    }
}
