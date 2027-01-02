// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The readers of a payment with a second auditor over raw words (SAU-0038 to SAU-0042, SAU-0050; SAU-0080 rows 9, 10, 11 and 15,
//! the reader's part). The words are the ones the token stores for the records of the pinned vectors, laid out by hand at the pinned
//! slots; `state::prepare` takes the reader's public key alone, so what it refuses is refused before any secret. UNAUDITED.
#![cfg(all(feature = "test-hooks", feature = "hazmat"))]

use serde_json::{json, Value};
use zether_prover::aud2_fixtures::{rng, AUDITOR, SECOND};
use zether_prover::aud2_state::{second, Form, Second, POOL_SECOND_LAYOUT, SECOND_LAYOUT};
use zether_prover::curve::{
    decode_point, decode_scalar, encode_point, keccak256, proof_system_id, ua_of, Bls12381, Fr, G,
};
use zether_prover::keys::ZetherKey;
use zether_prover::schnorr::{verify_second_opening, SecondEntry};
use zether_prover::state::{self, call_with_key, prepare, Credited, POOL_ROOT, ROOT};
use zether_prover::tax_fixtures::key;

type C = Bls12381;
type K = ZetherKey<C>;
type W = [u8; 32];
const P: usize = 128;
const BLOCK: u64 = 0x0102_0304_0506_0708;
const INDEX: u64 = 41;

fn read(path: &str) -> Vec<Value> {
    let p = format!("{}/../../smartcontracts/{path}", env!("CARGO_MANIFEST_DIR"));
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    v["rows"].as_array().unwrap().clone()
}
fn b(v: &Value) -> Vec<u8> {
    hex::decode(&v.as_str().unwrap()[2..]).unwrap()
}
fn w(v: &Value) -> W {
    b(v).try_into().unwrap()
}
fn h(x: &[u8]) -> String {
    format!("0x{}", hex::encode(x))
}
fn num(n: u64) -> W {
    let mut o = [0; 32];
    o[24..].copy_from_slice(&n.to_be_bytes());
    o
}
fn plus(a: &W, i: u64) -> W {
    let (mut o, mut carry) = (*a, u128::from(i));
    for x in o.iter_mut().rev() {
        let t = u128::from(*x) + (carry & 0xff);
        *x = t as u8;
        carry = (carry >> 8) + (t >> 8);
    }
    o
}
/// The value slot of the mapping at `slot` under `key`.
fn at(root: &W, slot: u64, key: &W) -> W {
    keccak256(&[&key[..], &plus(root, slot)].concat())
}
fn word(slot: &W, x: &W) -> Value {
    json!({"slot": h(slot), "word": h(x)})
}
fn words(slot: &W, xs: &[W]) -> Value {
    (0..)
        .zip(xs)
        .map(|(i, x)| word(&plus(slot, i), x))
        .collect()
}
/// `bytes` of 32 bytes or more at `slot`, or an empty one.
fn stored(slot: &W, x: &[u8]) -> Vec<Value> {
    if x.is_empty() {
        return vec![word(slot, &[0; 32])];
    }
    let mut out = vec![word(slot, &num(2 * x.len() as u64 + 1))];
    for (i, c) in x.chunks(32).enumerate() {
        let mut d = [0; 32];
        d[..c.len()].copy_from_slice(c);
        out.push(word(&plus(&keccak256(slot), i as u64), &d));
    }
    out
}
fn low(a: [u8; 20]) -> W {
    let mut o = [0; 32];
    o[12..].copy_from_slice(&a);
    o
}
fn blob(a: [u8; 20], x: &[u8]) -> Value {
    json!({"address": h(&a), "code": h(&[&[0][..], x].concat())})
}
/// `entrySecondAuditorMeta`, written out by the spec's fields from the low bit.
fn meta(index: u64, copy: bool, pool: bool, legs: u64, form: u64, block: u64) -> W {
    let mut o = [0; 32];
    let mut set = |at: usize, width: usize, x: u64| {
        for i in (0..width).filter(|i| x >> i & 1 == 1) {
            o[31 - (at + i) / 8] |= 1 << ((at + i) % 8);
        }
    };
    set(0, 64, index);
    set(64, 1, copy.into());
    set(65, 1, pool.into());
    set(66, 8, legs);
    set(74, 8, form);
    set(82, 64, block);
    o
}

const PTR: [u8; 20] = [0x5e; 20];

/// An entry with a second auditor: what each reader is given of it, and what it holds.
#[derive(Clone)]
struct Row {
    id: String,
    form: Form,
    copy: bool,
    c: K,
    /// Location, the two words and the entry's own words: every reader's.
    base: Value,
    reference: W,
    amounts: Vec<u64>,
    to: Vec<W>,
    pay_id: W,
    /// The three words of `entryRecords`.
    origin: Value,
    tax: Value,
    list: Value,
    pay: Value,
}

impl Row {
    fn of(&self, k: &K, more: &[(&str, &Value)]) -> Value {
        let mut v = self.base.clone();
        v["ua"] = json!(h(&k.ua()));
        for (name, x) in more {
            v[*name] = (*x).clone();
        }
        v
    }
    fn taxed(&self) -> bool {
        matches!(self.form, Form::Taxed | Form::PoolTaxed)
    }
    fn pool(&self) -> bool {
        matches!(self.form, Form::PoolWithdraw | Form::PoolTaxed)
    }
    /// C's request.
    fn second(&self) -> Value {
        let r = json!(h(&self.reference));
        let mut v = self.of(&self.c, &[("entryRef", &r), ("listWords", &self.list)]);
        match self.form {
            Form::Transfer => {
                v["taxWords"] = self.origin.clone();
                v["payIdWords"] = self.pay.clone();
            }
            Form::Taxed => {
                v["taxWords"] = self.origin.clone();
                v["secondTaxWords"] = self.tax.clone();
            }
            Form::PoolWithdraw => v["payIdWords"] = self.pay.clone(),
            Form::PoolTaxed => v["taxWords"] = self.tax.clone(),
        }
        v
    }
}

fn location(chain_id: &Value, uid: &Value, token: &Value) -> Value {
    json!({"curve": "bls12381", "family": "evm", "chainId": chain_id, "chainUid": uid, "token": token, "block": 1,
        "psid": h(&proof_system_id::<C>()), "tableBits": 18, "boundBits": 20})
}

/// The rows of `aud2_transfer.json` and `aud2_tax.json` as the token stores them.
fn balance_rows() -> Vec<Row> {
    let mut out = Vec::new();
    for (file, taxed) in [("aud2_transfer", false), ("aud2_tax", true)] {
        for r in read(&format!("vectors/zether/{file}.json")) {
            let reference = w(&r["entryRef"]);
            let (c, copy) = (key(SECOND), r["auditorOn"].as_bool().unwrap());
            let legs = r["legs"].as_array().unwrap();
            let hashed = taxed || r["recordMode"] == "HASH";
            let head = &r["header"];
            let mut base = location(
                &json!(int(&head["chainId"])),
                &head["chainUid"],
                &head["token"],
            );
            let (record, memo) = (b(&r["record"]), b(&r["memo"]));
            base["entrySecondAuditor"] = json!(h(&c.ua()));
            let m = legs.len() as u64;
            let form = if taxed { Form::Taxed } else { Form::Transfer };
            base["entrySecondAuditorMeta"] =
                json!(h(&meta(INDEX, copy, false, m, form as u64, BLOCK)));
            let slot = |n| at(&ROOT, n, &reference);
            let inline = if hashed { &[][..] } else { &record };
            base["entryWords"] = stored(&slot(30), inline).into();
            base["entryPtr"] = json!(h(&[0; 32]));
            if hashed {
                base["entryPtr"] = json!(h(&low(PTR)));
                base["blob"] = blob(PTR, &record);
                base["memoWords"] = stored(&slot(32), &memo).into();
            }
            let counter = int(&head["sendCounter"]);
            let mut o = [0; 32];
            o[2..10].copy_from_slice(&counter.to_be_bytes());
            let (mut t, pay_id) = (
                [0; 32],
                w(if taxed {
                    &r["words"]["payId"]
                } else {
                    &r["payId"]
                }),
            );
            let envelopes = r["envelopes"].as_array().map_or(0, Vec::len);
            if taxed {
                t[11] = int(&r["taxClass"]) as u8;
                t[10] = u8::from(m == 3) | u8::from(copy) << 1;
                if envelopes != 0 {
                    t[10] |= 12;
                    t[12..].copy_from_slice(&[0xe1; 20]);
                }
            }
            out.push(Row {
                id: format!("{file}: {}", r["id"].as_str().unwrap()),
                form,
                copy,
                reference,
                amounts: r["witness"]["v"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| u64::from_be_bytes(w(v)[24..].try_into().unwrap()))
                    .collect(),
                to: legs.iter().map(|l| ua_of::<C>(&point(&l["yTo"]))).collect(),
                pay_id,
                origin: words(&slot(18), &[o, key(0).ua(), [0; 32]]),
                tax: words(&slot(33), &[t, pay_id]),
                list: json!([word(
                    &plus(&keccak256(&at(&ROOT, 29, &c.ua())), INDEX),
                    &reference
                )]),
                pay: words(&slot(28), &[pay_id]),
                c,
                base,
            });
        }
    }
    out
}
/// A vector's integer, a number or its decimal string.
fn int(v: &Value) -> u64 {
    v.as_u64()
        .unwrap_or_else(|| v.as_str().unwrap().parse().unwrap())
}
fn point(v: &Value) -> G<C> {
    decode_point::<C>(&b(v)).unwrap()
}
fn scalar(x: u64) -> K {
    ZetherKey::from_secret(Fr::<C>::from(x)).unwrap()
}

/// The rows of `aud2_credit.json` and `aud2_tax_proofs.json` as the pool stores them.
fn pool_rows() -> Vec<Row> {
    let mut out = Vec::new();
    for r in read("vectors/zether-pool/aud2_credit.json") {
        let (s, d, c) = (&r["statement"], &r["domain"], scalar(0xc0c0));
        let (nf, copy) = (w(&s["nullifier"]), s["creditCopy"].as_bool().unwrap());
        let mut base = location(&d["chainId"], &d["chainUid"], &d["token"]);
        base["entrySecondAuditor"] = s["secondAuditorUA"].clone();
        base["entrySecondAuditorMeta"] = json!(h(&meta(INDEX, copy, true, 1, 4, BLOCK)));
        let mut w0 = [0; 32];
        w0[8..12].copy_from_slice(&(int(&s["keyEpoch"]) as u32).to_be_bytes());
        let slot = at(&POOL_ROOT, 173, &nf);
        let credit = [
            vec![word(&slot, &w0)],
            stored(&plus(&slot, 1), &b(&r["creditRecord"])),
        ]
        .concat();
        base["creditWords"] = credit.into();
        out.push(Row {
            id: r["name"].as_str().unwrap().into(),
            form: Form::PoolWithdraw,
            copy,
            reference: nf,
            amounts: vec![600],
            to: vec![w(&s["recipient"])],
            pay_id: w(&s["payId"]),
            origin: Value::Null,
            tax: Value::Null,
            list: json!([word(&plus(&keccak256(&at(&ROOT, 29, &c.ua())), INDEX), &nf)]),
            pay: words(&at(&ROOT, 28, &nf), &[w(&s["payId"])]),
            c,
            base,
        });
    }
    for r in read("vectors/zether-pool/aud2_tax_proofs.json") {
        let (a, d, c) = (&r["args"], &r["domain"], scalar(0x7ec8));
        let (nf, copy) = (w(&a["nullifier"]), r["creditCopies"].as_bool().unwrap());
        let mut base = location(&d["chainId"], &d["chainUid"], &d["token"]);
        let fee = w(&a["feePayee"]);
        let legs = 2 + u64::from(fee != [0; 32]);
        base["entrySecondAuditor"] = a["secondAuditorUA"].clone();
        base["entrySecondAuditorMeta"] = json!(h(&meta(INDEX, copy, true, legs, 5, BLOCK)));
        let mut w0 = low(PTR);
        w0[8..12].copy_from_slice(&(int(&r["keyEpoch"]) as u32).to_be_bytes());
        base["creditWords"] = json!([word(&at(&POOL_ROOT, 174, &nf), &w0)]);
        base["blob"] = blob(PTR, &b(&r["stored"]["creditRecord"]));
        let mut t = [0; 32];
        (t[31], t[30]) = (
            int(&a["taxClass"]) as u8,
            u8::from(legs == 3) | u8::from(copy) << 1,
        );
        for e in r["envelopes"].as_array().unwrap() {
            t[30] |= 4 << e["role"].as_u64().unwrap();
            t[10..30].copy_from_slice(&[0xe1; 20]);
        }
        let mut memo = [0; 32];
        memo[8..].copy_from_slice(&b(&r["splitMemo"]));
        let (payee, account) = (w(&a["payee"]), w(&a["taxAccount"]));
        let tax = [t, payee, account, fee, w(&a["payId"]), memo];
        out.push(Row {
            id: r["id"].as_str().unwrap().into(),
            form: Form::PoolTaxed,
            copy,
            reference: nf,
            amounts: vec![int(&r["opening"]["amount"])],
            to: vec![payee, account, fee],
            pay_id: w(&a["payId"]),
            origin: Value::Null,
            tax: words(&at(&POOL_ROOT, 175, &nf), &tax),
            list: json!([word(&plus(&keccak256(&at(&ROOT, 29, &c.ua())), INDEX), &nf)]),
            pay: words(&at(&ROOT, 28, &nf), &[[0; 32]]),
            c,
            base,
        });
    }
    out
}
fn rows() -> Vec<Row> {
    [balance_rows(), pool_rows()].concat()
}
/// One row of each form, with the state's copy and without.
fn one_of_each() -> Vec<Row> {
    let mut seen = Vec::new();
    rows()
        .into_iter()
        .filter(|r| {
            let k = (r.form, r.copy);
            let new = !seen.contains(&k);
            seen.push(k);
            new
        })
        .collect()
}

fn call(cmd: &str, v: &Value, k: &K) -> Result<Value, String> {
    call_with_key(cmd, v, k, &mut rng(3))
}
fn refused(cmd: &str, v: &Value, y: &G<C>, what: &str) {
    assert!(prepare(cmd, v, y).is_err(), "{what}: accepted");
}

#[test]
fn second_layout_is_the_pin() {
    let p = format!(
        "{}/../../smartcontracts/evm/test/v2/layout/namespaces.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let j: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    for (name, rows) in [
        ("zether", SECOND_LAYOUT),
        ("zetherPool", POOL_SECOND_LAYOUT),
    ] {
        let l = &j[name];
        let labels = l["labels"].as_array().unwrap();
        let pinned = labels
            .iter()
            .filter(|x| x.as_str().unwrap().contains("econdAuditor"));
        assert_eq!(
            pinned.count(),
            rows.len(),
            "{name}: every pinned word of a second auditor"
        );
        for (label, slot, inner, byte, width) in rows {
            let i = labels.iter().position(|x| x == label).unwrap();
            let of = |k: &str| l[k][i].as_u64().unwrap();
            assert_eq!(
                [of("slots"), of("inner"), of("bytes"), of("widths")],
                [*slot, *inner, *byte as u64, *width as u64],
                "{label}"
            );
        }
    }
}

/// Every field of the meta word, each filling its bits; what no landing writes is refused.
#[test]
fn the_meta_word_reads_back() {
    let of = |ua: W, m: W| {
        second(&json!({"entrySecondAuditor": h(&ua), "entrySecondAuditorMeta": h(&m)}))
    };
    for (form, n, pool, legs) in [
        (Form::Transfer, 1, false, 16),
        (Form::Taxed, 3, false, 3),
        (Form::PoolWithdraw, 4, true, 1),
        (Form::PoolTaxed, 5, true, 2),
    ] {
        for state_copy in [false, true] {
            for (index, landed_block) in [(u64::MAX, 0), (0, u64::MAX), (INDEX, BLOCK)] {
                let want = Second {
                    ua: [7; 32],
                    index,
                    state_copy,
                    form,
                    legs: legs as usize,
                    landed_block,
                };
                let m = meta(index, state_copy, pool, legs, n, landed_block);
                assert_eq!(of([7; 32], m).unwrap(), Some(want));
            }
        }
    }
    assert_eq!(of([0; 32], [0; 32]).unwrap(), None);
    let good = |legs, form, pool| meta(1, true, pool, legs, form, 9);
    let mut over = good(1, 1, false);
    over[13] |= 4; // bit 146
    for (ua, m, what) in [
        ([0; 32], good(1, 1, false), "a meta word without the UA"),
        ([7; 32], [0; 32], "a UA without its meta word"),
        ([7; 32], good(0, 1, false), "no leg"),
        ([7; 32], good(17, 1, false), "17 legs"),
        ([7; 32], good(1, 3, false), "a taxed payment of one leg"),
        ([7; 32], good(4, 3, false), "a taxed payment of four legs"),
        ([7; 32], good(2, 4, true), "a pool withdraw of two legs"),
        ([7; 32], good(1, 1, true), "a transfer from the pool"),
        (
            [7; 32],
            good(2, 5, false),
            "a pool payout that is no pool's",
        ),
        ([7; 32], good(1, 2, false), "form 2, which is not Zether's"),
        ([7; 32], good(2, 6, true), "an unknown form"),
        ([7; 32], over, "a bit past landedBlock"),
    ] {
        assert!(of(ua, m).is_err(), "{what}");
    }
}

/// SAU-0042: C reads the payee, its amount, the block, the payer of a payment from a balance and the reference, on every form.
#[test]
fn c_reads_every_form() {
    for r in rows() {
        let v = call("secondAuditorRead", &r.second(), &r.c)
            .unwrap_or_else(|e| panic!("{}: {e}", r.id));
        let copies = if r.taxed() { 1 } else { r.to.len() };
        let legs: Vec<Value> =
            r.to.iter()
                .zip(&r.amounts)
                .take(copies)
                .map(|(to, v)| json!({"toUA": h(to), "amount": v.to_string()}))
                .collect();
        let payer = (!r.pool()).then(|| json!({"ua": h(&key(0).ua()), "sendCounter": 3}));
        let want = json!({"entryRef": h(&r.reference), "form": r.form as u8, "landedBlock": BLOCK, "payer": payer,
            "payId": h(&r.pay_id), "legs": legs});
        assert_eq!(v, want, "{}", r.id);
    }
}

/// An amount past the caller's bound is said so (as built), and is no opening.
#[test]
fn an_amount_above_the_bound() {
    let r = rows()
        .into_iter()
        .find(|r| r.amounts == [100_000, 8_007])
        .unwrap();
    let mut v = r.second();
    v["boundBits"] = json!(12);
    let out = call("secondAuditorRead", &v, &r.c).unwrap();
    assert_eq!(
        out["legs"],
        json!([{"toUA": h(&r.to[0]), "aboveBound": true}])
    );
    v["index"] = json!(0);
    assert_eq!(
        call("secondAuditorDisclose", &v, &r.c).unwrap_err(),
        "no disclosure of this copy"
    );
}

type Change = Box<dyn Fn(&mut Value)>;
fn set(name: &'static str, x: Value) -> Change {
    Box::new(move |v| v[name] = x.clone())
}
fn drop_field(name: &'static str) -> Change {
    Box::new(move |v| {
        v.as_object_mut().unwrap().remove(name).expect(name);
    })
}
/// Flips the last bit of the hex string at `path`.
fn flip(path: &'static str) -> Change {
    Box::new(move |v| {
        let x = v.pointer_mut(path).expect(path);
        let mut d = b(x);
        *d.last_mut().unwrap() ^= 1;
        *x = json!(h(&d));
    })
}

/// SAU-0040, SAU-0080 row 10: one change each, refused on the words alone, before any secret. `prepare` has no key.
#[test]
fn c_refuses_one_change() {
    for r in one_of_each() {
        let good = r.second();
        prepare("secondAuditorRead", &good, &r.c.y).unwrap();
        let mut cases: Vec<(&str, Change)> = vec![
            ("no second-auditor UA", drop_field("entrySecondAuditor")),
            ("no meta word", drop_field("entrySecondAuditorMeta")),
            ("no list word", drop_field("listWords")),
            ("no reference", drop_field("entryRef")),
            (
                "an entry without a second auditor",
                Box::new(|v| {
                    v["entrySecondAuditor"] = json!(h(&[0; 32]));
                    v["entrySecondAuditorMeta"] = json!(h(&[0; 32]));
                }),
            ),
            (
                "another auditor's entry",
                set("entrySecondAuditor", json!(h(&key(AUDITOR).ua()))),
            ),
            ("another reference in the list", flip("/listWords/0/word")),
            (
                "the list's word of another index",
                flip("/listWords/0/slot"),
            ),
            (
                "an index the list word is not at",
                flip("/entrySecondAuditorMeta"),
            ),
            ("another reference", flip("/entryRef")),
            ("the state's copy denied or claimed", {
                let c = !r.copy;
                Box::new(move |v| {
                    let mut m = w(&v["entrySecondAuditorMeta"]);
                    m[23] ^= 1;
                    assert_eq!(m[23] & 1 == 1, c);
                    v["entrySecondAuditorMeta"] = json!(h(&m));
                })
            }),
            ("another number of legs", {
                Box::new(|v| {
                    let mut m = w(&v["entrySecondAuditorMeta"]);
                    m[23] ^= 4;
                    v["entrySecondAuditorMeta"] = json!(h(&m));
                })
            }),
        ];
        if r.pool() {
            cases.push(("no credit words", drop_field("creditWords")));
            cases.push((
                "an origin of a pool payout",
                set("fromUA", json!(h(&[1; 32]))),
            ));
            cases.push((
                "the credit's word of another slot",
                flip("/creditWords/0/slot"),
            ));
        } else {
            cases.push(("no origin", drop_field("taxWords")));
            cases.push(("no entry words", drop_field("entryWords")));
            cases.push(("another sender", flip("/taxWords/1/word")));
            cases.push((
                "no sender",
                Box::new(|v| v["taxWords"][1]["word"] = json!(h(&[0; 32]))),
            ));
            cases.push((
                "another counter",
                Box::new(|v| {
                    let mut o = w(&v["taxWords"][0]["word"]);
                    o[9] ^= 1;
                    v["taxWords"][0]["word"] = json!(h(&o));
                }),
            ));
            cases.push((
                "a tax record in the built place",
                Box::new(|v| {
                    let mut o = w(&v["taxWords"][0]["word"]);
                    (o[11], o[12]) = (1, 0);
                    v["taxWords"][0]["word"] = json!(h(&o));
                }),
            ));
            cases.push(("a reference in the built place", flip("/taxWords/2/word")));
            cases.push((
                "the entry's words of another slot",
                flip("/entryWords/0/slot"),
            ));
        }
        let apart = if r.form == Form::Taxed {
            "secondTaxWords"
        } else {
            "payIdWords"
        };
        if r.form != Form::PoolTaxed {
            cases.push(("no words of the reference", drop_field(apart)));
        }
        match r.form {
            Form::Transfer | Form::PoolWithdraw => {
                cases.push(("the reference of another slot", flip("/payIdWords/0/slot")))
            }
            Form::Taxed => cases.push((
                "the tax record of another slot",
                flip("/secondTaxWords/0/slot"),
            )),
            Form::PoolTaxed => cases.push(("no tax record", drop_field("taxWords"))),
        }
        for (what, change) in cases {
            let mut v = good.clone();
            change(&mut v);
            refused(
                "secondAuditorRead",
                &v,
                &r.c.y,
                &format!("{}: {what}", r.id),
            );
        }
        refused(
            "secondAuditorRead",
            &r.second(),
            &key(1).y,
            "another reader",
        );
        // another reader whose own UA the location names
        refused(
            "secondAuditorRead",
            &{
                let mut v = r.second();
                v["ua"] = json!(h(&key(1).ua()));
                v
            },
            &key(1).y,
            "another reader's location",
        );
    }
}

/// Another entry's words under this reference, each at its own place: C holds the origin to the reference (SAU-0040).
#[test]
fn c_refuses_another_entrys_words() {
    let x = keccak256(b"another entry");
    let moved = |slot: u64, l: &Value| {
        let l: Vec<W> = l
            .as_array()
            .unwrap()
            .iter()
            .map(|r| w(&r["word"]))
            .collect();
        words(&at(&ROOT, slot, &x), &l)
    };
    for r in one_of_each().into_iter().filter(|r| !r.pool()) {
        let mut o = r.clone();
        (o.reference, o.list[0]["word"]) = (x, json!(h(&x)));
        (o.origin, o.tax, o.pay) = (moved(18, &r.origin), moved(33, &r.tax), moved(28, &r.pay));
        refused("secondAuditorRead", &o.second(), &r.c.y, "another entry");
    }
}

/// The point at `i` of a stored record of `row`, and the record written back into its words.
fn rewrite(r: &Row, edit: impl FnOnce(&mut Vec<u8>)) -> Row {
    let mut r = r.clone();
    let mut code = if r.base["blob"].is_object() {
        b(&r.base["blob"]["code"])[1..].to_vec()
    } else {
        Vec::new()
    };
    let field = if r.pool() {
        "creditWords"
    } else {
        "entryWords"
    };
    if code.is_empty() {
        let l = r.base[field].as_array().unwrap();
        let from = usize::from(r.pool());
        let len = (u64::from_be_bytes(w(&l[from]["word"])[24..].try_into().unwrap()) / 2) as usize;
        let mut data: Vec<u8> = l[from + 1..].iter().flat_map(|x| w(&x["word"])).collect();
        data.truncate(len);
        edit(&mut data);
        let mut words = l[..from].to_vec();
        words.extend(stored(&w(&l[from]["slot"]), &data));
        r.base[field] = words.into();
    } else {
        edit(&mut code);
        r.base["blob"] = blob(PTR, &code);
    }
    r
}

/// The stored length and the layout byte are the form's, and a leg without C's copy is refused: C has nothing to read there.
#[test]
fn c_refuses_another_layout() {
    for r in one_of_each() {
        let y = r.c.y;
        let head = if r.pool() { 0 } else { 17 };
        let points = |r: &Row| {
            if r.taxed() {
                5 * r.to.iter().filter(|t| **t != [0; 32]).count() + 1
            } else {
                6 * r.to.len()
            }
        };
        let n = points(&r);
        prepare("secondAuditorRead", &rewrite(&r, |_| ()).second(), &y).unwrap();
        let mut cases = vec![
            ("one point more", rewrite(&r, |x| x.extend([0; P]))),
            (
                "one point less",
                rewrite(&r, |x| x.truncate(head + (n - 1) * P)),
            ),
            ("one byte more", rewrite(&r, |x| x.push(0))),
            (
                "no C_aud2",
                rewrite(&r, |x| x[head + 5 * P..head + 6 * P].fill(0)),
            ),
            (
                "no D_aud",
                rewrite(&r, |x| x[head + 4 * P..head + 5 * P].fill(0)),
            ),
            (
                "a point off the curve",
                rewrite(&r, |x| x[head + 6 * P - 1] ^= 1),
            ),
        ];
        if !r.pool() {
            cases.push(("the other layout byte", rewrite(&r, |x| x[16] ^= 1)));
        }
        for (what, bad) in cases {
            refused(
                "secondAuditorRead",
                &bad.second(),
                &y,
                &format!("{}: {what}", r.id),
            );
        }
    }
}

/// SAU-0050: C's opening verifies for its leg, amount, reference and key alone; every refusal answers alike.
#[test]
fn c_discloses_its_copy() {
    for r in one_of_each() {
        let mut v = r.second();
        v["index"] = json!(0);
        let out = call("secondAuditorDisclose", &v, &r.c).unwrap();
        assert_eq!(
            (&out["kind"], &out["index"], &out["entryRef"]),
            (&json!(4), &json!(0), &json!(h(&r.reference)))
        );
        assert_eq!(out["amount"], json!(r.amounts[0].to_string()));
        let p = prepare("secondAuditorRead", &r.second(), &r.c.y).unwrap();
        let read = p.second_read().unwrap();
        let e = SecondEntry::<C> {
            chain_id: p.chain_id(),
            chain_uid: p.chain_uid(),
            token: p.token(),
            entry_ref: r.reference,
            index: 0,
            c_aud2: read.copies[0].1.c,
            d_aud: read.copies[0].1.d,
            second_auditor: r.c.ua(),
        };
        let opening = b(&out["opening"]);
        verify_second_opening(&e, r.amounts[0], &opening).unwrap();
        assert!(verify_second_opening(&e, r.amounts[0] + 1, &opening).is_err());
        let copies = if r.taxed() { 1 } else { r.to.len() };
        let mut bad: Vec<(&str, Change)> = vec![
            ("no index", drop_field("index")),
            ("a leg without a copy", set("index", json!(copies))),
            ("another reference in the list", flip("/listWords/0/word")),
            (
                "another auditor's entry",
                set("entrySecondAuditor", json!(h(&key(AUDITOR).ua()))),
            ),
        ];
        if !r.pool() {
            bad.push(("another sender", flip("/taxWords/1/word")));
        }
        for (what, change) in bad {
            let mut v = v.clone();
            change(&mut v);
            let e = call("secondAuditorDisclose", &v, &r.c).unwrap_err();
            assert_eq!(e, "no disclosure of this copy", "{}: {what}", r.id);
        }
    }
}

/// `modes`, the entry's two audit words and the shared auditor's key at the token's epoch 0.
fn audit(v: &mut Value, copy: bool) {
    let mut modes = [0; 32];
    modes[10] = 1; // auditorMode
    v["modes"] = json!(h(&modes));
    v["entryAuditorMeta"] = json!(h(&[0; 32]));
    v["entryAuditorUA"] = json!(h(&[0; 32]));
    let y = if copy {
        encode_point::<C>(&key(AUDITOR).y)
    } else {
        Vec::new()
    };
    v["auditorKeyWords"] = stored(&plus(&ROOT, 5), &y).into();
}

/// The payee's leg from its credit index, the sender's recovery and the state's auditor's read of an entry with C (SAU-0038): each takes
/// the two words, and refuses the entry read without them or with them zero.
#[test]
fn the_built_readers_take_the_two_words() {
    for r in one_of_each().into_iter().filter(|r| !r.pool()) {
        let (from, n) = (json!(h(&key(0).ua())), json!(3));
        let mut requests = vec![];
        // the payee
        let payee = key(if r.taxed() { 1 } else { 10 });
        let index = at(&ROOT, 19, &payee.ua());
        let index = keccak256(&[&num(6)[..], &index].concat());
        let mut v = r.of(&payee, &[("taxWords", &r.origin)]);
        v["pendingSeq"] = json!(6);
        v["indexWords"] = json!([word(&index, &r.reference)]);
        v["nullifierWords"] = json!([word(&at(&POOL_ROOT, 69, &r.reference), &[0; 32])]);
        if r.taxed() {
            v["secondTaxWords"] = r.tax.clone();
        } else {
            v["payIdWords"] = r.pay.clone();
        }
        let p = prepare("receivedCredit", &v, &payee.y).unwrap_or_else(|e| panic!("{}: {e}", r.id));
        assert_eq!(
            state::credit_amount(&p, &payee).unwrap(),
            Some(r.amounts[0]),
            "{}",
            r.id
        );
        let s = p.second().unwrap();
        assert_eq!(
            (s.ua, s.state_copy, s.landed_block),
            (r.c.ua(), r.copy, BLOCK)
        );
        assert_eq!(p.second_pay_id(), Some(r.pay_id));
        assert_eq!(p.credited() == Some(&Credited::Taxed), r.taxed());
        requests.push(("receivedCredit", v, payee.y));
        // the sender
        let mut v = r.of(&key(0), &[("fromUA", &from), ("sendCounter", &n)]);
        audit(&mut v, r.copy);
        let out = call("recoverTransfer", &v, &key(0)).unwrap_or_else(|e| panic!("{}: {e}", r.id));
        let amounts: Vec<u64> = out["legs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["amount"].as_str().unwrap().parse().unwrap())
            .collect();
        assert_eq!(
            (amounts, &out["auditorIncluded"]),
            (r.amounts.clone(), &json!(r.copy)),
            "{}",
            r.id
        );
        assert_eq!(out["secondAuditorUA"], json!(h(&r.c.ua())));
        requests.push(("recoverTransfer", v.clone(), key(0).y));
        // the state's auditor, which an entry without its copy refuses
        v["ua"] = json!(h(&key(AUDITOR).ua()));
        v["taxWords"] = r.origin.clone();
        if r.taxed() {
            v["secondTaxWords"] = r.tax.clone();
        }
        let read = call("auditorRead", &v, &key(AUDITOR));
        if r.copy {
            let read = read.unwrap_or_else(|e| panic!("{}: {e}", r.id));
            for (l, a) in read["legs"].as_array().unwrap().iter().zip(&r.amounts) {
                assert_eq!(l["amount"], json!(a.to_string()), "{}", r.id);
            }
            requests.push(("auditorRead", v, key(AUDITOR).y));
        } else {
            assert!(read.is_err(), "{}: a copy that is not there", r.id);
        }
        // a receiver's disclosure
        let mut v = r.of(
            &payee,
            &[
                ("fromUA", &from),
                ("sendCounter", &n),
                ("index", &json!(0)),
                ("kind", &json!("receiver")),
            ],
        );
        assert_eq!(
            call("openDisclosure", &v, &payee).unwrap()["amount"],
            json!(r.amounts[0].to_string())
        );
        requests.push(("openDisclosure", v.clone(), payee.y));
        (v["kind"], v["ua"]) = (json!("auditor"), json!(h(&key(AUDITOR).ua())));
        audit(&mut v, r.copy);
        assert_eq!(
            call("openDisclosure", &v, &key(AUDITOR)).is_ok(),
            r.copy,
            "{}",
            r.id
        );
        for (cmd, v, y) in requests {
            for name in ["entrySecondAuditor", "entrySecondAuditorMeta"] {
                let mut v = v.clone();
                drop_field(name)(&mut v);
                let e = prepare(cmd, &v, &y).err().expect(cmd);
                assert_eq!(e, format!("missing `{name}`"), "{cmd}: {}", r.id);
            }
            let mut v = v;
            v["entrySecondAuditor"] = json!(h(&[0; 32]));
            v["entrySecondAuditorMeta"] = json!(h(&[0; 32]));
            refused(cmd, &v, &y, &format!("{cmd}: {}: read as built", r.id));
        }
    }
}

/// The sender's recovery holds C's copies to its own key and to the UA the record names.
#[test]
fn the_sender_recovers_no_other_copy() {
    let r = one_of_each()
        .into_iter()
        .find(|r| r.form == Form::Transfer && !r.copy)
        .unwrap();
    let of = |r: &Row| {
        let mut v = r.of(
            &key(0),
            &[
                ("fromUA", &json!(h(&key(0).ua()))),
                ("sendCounter", &json!(3)),
            ],
        );
        audit(&mut v, false);
        v
    };
    call("recoverTransfer", &of(&r), &key(0)).unwrap();
    let other = |i: usize| {
        rewrite(&r, |x| {
            let o = 17 + i * P;
            x[o..o + P].copy_from_slice(&encode_point::<C>(&key(3).y));
        })
    };
    for (what, bad) in [("D_aud", other(4)), ("C_aud2", other(5))] {
        prepare("recoverTransfer", &of(&bad), &key(0).y).unwrap();
        let e = call("recoverTransfer", &of(&bad), &key(0)).unwrap_err();
        assert_eq!(e, "the rebuilt copies are not the record's", "{what}");
    }
}

/// The pool's readers on a payout with C: the payee's credit, the state's auditor's copy and the taxed copies, by the words and the
/// spend's kind; without the state's copy its `D` is C's and no copy of the state's auditor.
#[test]
fn the_pool_readers_take_the_two_words() {
    for r in pool_rows() {
        let nf = json!(h(&r.reference));
        let zero = |v: &Value| {
            let mut v = v.clone();
            v["entrySecondAuditor"] = json!(h(&[0; 32]));
            v["entrySecondAuditorMeta"] = json!(h(&[0; 32]));
            v
        };
        if r.taxed() {
            let payee = scalar(0x7ec0);
            let raw = read("vectors/zether-pool/aud2_tax_proofs.json");
            let raw = raw
                .iter()
                .find(|x| x["id"].as_str() == Some(&r.id))
                .unwrap();
            let mut v = r.of(&payee, &[("nf", &nf), ("taxWords", &r.tax)]);
            let data = b(&raw["stored"]["taxRecord"]["envelopeData"]);
            if !data.is_empty() {
                v["envelopeBlob"] = blob([0xe1; 20], &data);
            }
            if payee.ua() == r.to[0] {
                let out = call("poolTaxed", &v, &payee).unwrap_or_else(|e| panic!("{}: {e}", r.id));
                assert_eq!(out["amount"], json!(r.amounts[0].to_string()));
            }
            let p = prepare("poolTaxed", &v, &payee.y).unwrap_or_else(|e| panic!("{}: {e}", r.id));
            assert_eq!(p.second_pay_id(), Some(r.pay_id));
            refused("poolTaxed", &zero(&v), &payee.y, "read as built");
            let auditor = decode_point::<C>(&b(&raw["auditorKey"])).unwrap();
            let mut modes = [0; 32];
            modes[6..10].copy_from_slice(&(raw["keyEpoch"].as_u64().unwrap() as u32).to_be_bytes());
            v["ua"] = json!(h(&ua_of::<C>(&auditor)));
            v["modes"] = json!(h(&modes));
            v["auditorKeyWords"] = stored(&plus(&ROOT, 5), &b(&raw["auditorKey"])).into();
            let read = prepare("poolTaxedCopies", &v, &auditor).is_ok();
            assert_eq!(read, r.copy, "{}: the state's copies", r.id);
            continue;
        }
        let payee = scalar(0x7ecf);
        let v = r.of(&payee, &[("nf", &nf), ("payIdWords", &r.pay)]);
        let out = call("poolCredit", &v, &payee).unwrap_or_else(|e| panic!("{}: {e}", r.id));
        assert_eq!(out["amount"], json!("600"));
        let p = prepare("poolCredit", &v, &payee.y).unwrap();
        assert_eq!(p.second_pay_id(), Some(r.pay_id));
        // a reference that was not read is no missing one
        let bare = r.of(&payee, &[("nf", &nf)]);
        refused("poolCredit", &bare, &payee.y, "no words of the reference");
        refused("poolCredit", &zero(&v), &payee.y, "read as built");
        // the token's credit index and the spend's kind 5
        let index = keccak256(&[&num(6)[..], &at(&ROOT, 19, &payee.ua())].concat());
        let spent = |kind: u8| {
            json!([word(
                &at(&POOL_ROOT, 69, &r.reference),
                &num(u64::from(kind) | 9 << 8)
            )])
        };
        let mut v = r.of(&payee, &[("payIdWords", &r.pay)]);
        v["spend"] = json!({"creditWords": v["creditWords"]});
        v.as_object_mut().unwrap().remove("creditWords");
        v["pendingSeq"] = json!(6);
        v["indexWords"] = json!([word(&index, &r.reference)]);
        v["taxWords"] = words(&at(&ROOT, 18, &r.reference), &[[0; 32]; 3]);
        v["nullifierWords"] = spent(5);
        let p = prepare("receivedCredit", &v, &payee.y).unwrap_or_else(|e| panic!("{}: {e}", r.id));
        assert_eq!(state::credit_amount(&p, &payee).unwrap(), Some(600));
        assert_eq!(p.second_pay_id(), Some(r.pay_id));
        for kind in [3, 4, 6] {
            let mut v = v.clone();
            v["nullifierWords"] = spent(kind);
            refused("receivedCredit", &v, &payee.y, &format!("kind {kind}"));
        }
        // the state's auditor's
        let auditor = scalar(0xa0d1);
        let mut modes = [0; 32];
        modes[6..10].copy_from_slice(&3u32.to_be_bytes());
        let mut v = r.of(&auditor, &[]);
        v["index"] = json!(2);
        v["spendWords"] = json!([word(&at(&POOL_ROOT, 71, &num(2)), &r.reference)]);
        v["linkWords"] = json!([word(&at(&POOL_ROOT, 169, &r.reference), &[0; 32])]);
        v["modes"] = json!(h(&modes));
        v["auditorKeyWords"] = stored(&plus(&ROOT, 5), &encode_point::<C>(&auditor.y)).into();
        v["labels"] = json!([]);
        let out = call("poolLink", &v, &auditor).unwrap_or_else(|e| panic!("{}: {e}", r.id));
        let copy = r.copy.then(|| json!({"amount": "600", "keyEpoch": 3}));
        assert_eq!(out["credit"], json!(copy), "{}: the state's copy", r.id);
        refused("poolLink", &zero(&v), &auditor.y, "read as built");
    }
}

/// SAU-0038, SAU-0050: the words the token stored for a payment with a second auditor in every form
/// (`ZetherSecondAuditorStateVectors.t.sol`): each reader's answer, each refusal before the key, and each opening of C that
/// `ZetherDisclosure` accepted.
#[test]
fn contract_written_rows() {
    let p = format!(
        "{}/../../smartcontracts/vectors/zether/state_second_auditor.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let list = |k: &str| v[k].as_array().unwrap();
    // zether-prover's `r33_keys.json`: bob `m/12381/60/1/7`, dave `/1/8` (C here), the token's auditor `/0/8`
    let by = |r: &Value| -> K {
        let x = match r["key"].as_str().unwrap() {
            "bob" => "63a37d32de25c85eafe97a566343e5cae9bf7b957229c247f3ab2c8dc20b1c5a",
            "dave" => "2592aae4a72ff35d24196d8aa5fbf03bb270d3a83056fa7a6b31fb8700bb882e",
            _ => "25f771eaad146dd5c0a479073adf0bdcef837123e5e61770d13bd5f8a9e3e1d9",
        };
        ZetherKey::from_secret(decode_scalar::<C>(&hex::decode(x).unwrap()).unwrap()).unwrap()
    };
    let cmd = |r: &Value| r["cmd"].as_str().unwrap().to_owned();
    for r in list("reads") {
        let out = call_with_key(&cmd(r), &r["request"], &by(r), &mut rng(1)).unwrap();
        assert_eq!(out, r["answer"], "{}", r["name"]);
    }
    for r in list("refused") {
        assert!(
            prepare(&cmd(r), &r["request"], &by(r).y).is_err(),
            "{}",
            r["name"]
        );
    }
    let mut n = 0;
    for o in list("openings") {
        let row = list("reads")
            .iter()
            .find(|r| r["name"] == o["row"])
            .unwrap();
        let p = prepare(&cmd(row), &row["request"], &by(row).y).unwrap();
        let read = p.second_read().unwrap();
        let index = o["index"].as_u64().unwrap();
        let e = SecondEntry::<C> {
            chain_id: p.chain_id(),
            chain_uid: p.chain_uid(),
            token: p.token(),
            entry_ref: w(&row["request"]["entryRef"]),
            index,
            c_aud2: read.copies[index as usize].1.c,
            d_aud: read.copies[index as usize].1.d,
            second_auditor: w(&v["secondAuditorUA"]),
        };
        let amount: u64 = o["amount"].as_str().unwrap().parse().unwrap();
        assert_eq!(o["kind"], 4);
        verify_second_opening(&e, amount, &b(&o["opening"])).unwrap();
        assert!(verify_second_opening(&e, amount + 1, &b(&o["opening"])).is_err());
        n += 1;
    }
    assert_eq!((list("reads").len(), list("refused").len(), n), (14, 22, 6));
}
