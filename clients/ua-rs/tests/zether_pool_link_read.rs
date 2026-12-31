// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 23: `zetherPoolLinkRead` (ZAP-0074; ZAP-0013, ZAP-0040, ZAP-0065) on the auditor's handle over
//! `smartcontracts/vectors/zether-pool/state.json`'s raw words, read at the pinned layout
//! (`smartcontracts/evm/test/v2/layout/namespaces.json`, `zetherPool` and `zether`). The auditor keys are the writer's
//! (`X_AUD` 0xA0D17 at epoch 0, `X_AUD2` 0xA0D172 from epoch 1). Histories: `link_lineage` (`auditorLink` on: hidden
//! withdraws with the copy, without it, a zero payout, a public withdraw, then epoch 1), `lineage_bundle` (`auditorLink`
//! off: kind-3 spends with a copy and no link, at epochs 0 and 1), `bound_bundle` (a copy above the bound). The refusals
//! are in `no_oracle.rs`'s form: one code (`Argument`), the key unused (the arena's use counter; RFP-0009). The page-set
//! reader is Task 22's (`zether_pool_recover.rs`), in part, copied. UNAUDITED.

use scaas_ua::facade::zether::{vectors_key_uses, ZetherKey};
use scaas_ua::facade::zether_pool::link::{LinkCredit, LinkLabel, LinkRead};
use scaas_ua::wallet::Error;
use serde_json::{json, Value};
use std::collections::HashMap;
use zether_prover::curve::{decode_point, encode_point, Bls12381, Fr};
use zether_prover::elgamal::encrypt;

#[path = "support/pool_body.rs"]
mod pool_body;

type Word = [u8; 32];

fn read(path: &str) -> Value {
    let p = format!("{}/../../smartcontracts/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("{p}"))).unwrap()
}

fn hx(s: &Value) -> Vec<u8> {
    hex::decode(s.as_str().unwrap().trim_start_matches("0x")).unwrap()
}

fn w32(s: &Value) -> Word {
    hx(s).try_into().unwrap()
}

fn h32(w: &[u8]) -> String {
    format!("0x{}", hex::encode(w))
}

fn history(name: &str) -> Value {
    read("vectors/zether-pool/state.json")["histories"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["name"] == name)
        .unwrap_or_else(|| panic!("no history {name}"))
        .clone()
}

/// The auditor handle of the writer's secret `x`.
fn auditor(x: u64) -> ZetherKey {
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let mut s = [0u8; 32];
    s[24..].copy_from_slice(&x.to_be_bytes());
    ZetherKey::vectors_from_secret(&s).unwrap()
}

const X_AUD: u64 = 0xA0D17;
const X_AUD2: u64 = 0xA0D172;

/// The namespace `ns`'s field `n`.
fn field_of(ns: &str, n: u8) -> Word {
    let j = read("evm/test/v2/layout/namespaces.json");
    let mut root = w32(&j[ns]["root"]);
    root[31] = n;
    root
}

fn field(n: u8) -> Word {
    field_of("zetherPool", n)
}

fn at(key: &Word, slot: &Word) -> Word {
    scaas_ua::keccak256(&[&key[..], slot].concat())
}

fn idx(i: u64) -> Word {
    let mut k = [0u8; 32];
    k[24..].copy_from_slice(&i.to_be_bytes());
    k
}

fn plus(slot: &Word, n: u64) -> Word {
    let mut w = *slot;
    let mut carry = u128::from(n);
    for i in (0..32).rev() {
        if carry == 0 {
            break;
        }
        let x = u128::from(w[i]) + carry;
        w[i] = (x & 0xff) as u8;
        carry = x >> 8;
    }
    w
}

/// The `final` page set's words and created code.
struct Set {
    h: Value,
    words: HashMap<Word, Word>,
    code: HashMap<Vec<u8>, Vec<u8>>,
}

fn set(name: &str) -> Set {
    let h = history(name);
    let s = h["pageSets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "final")
        .unwrap()
        .clone();
    let pairs = |k: &str| -> Vec<(Value, Value)> {
        s[k].as_array()
            .unwrap()
            .iter()
            .map(|p| (p[0].clone(), p[1].clone()))
            .collect()
    };
    Set {
        words: pairs("words")
            .iter()
            .map(|(k, v)| (w32(k), w32(v)))
            .collect(),
        code: pairs("code").iter().map(|(k, v)| (hx(k), hx(v))).collect(),
        h,
    }
}

impl Set {
    fn word(&self, slot: &Word) -> Word {
        *self.words.get(slot).unwrap_or(&[0; 32])
    }
    /// The words of the `bytes` at `slot`: its length slot, then its data slots.
    fn bytes_words(&self, slot: &Word) -> Value {
        let w = self.word(slot);
        let n = if w[31] & 1 == 1 {
            (u64::from_be_bytes(w[24..].try_into().unwrap()) / 2) as usize
        } else {
            0
        };
        let base = scaas_ua::keccak256(slot);
        Value::Array(
            std::iter::once(*slot)
                .chain((0..n.div_ceil(32) as u64).map(|i| plus(&base, i)))
                .map(|x| json!({"slot": h32(&x), "word": h32(&self.word(&x))}))
                .collect(),
        )
    }
    /// `spends[i]` and its kind (the nullifier record's low byte).
    fn spends(&self) -> Vec<(Word, u8)> {
        let c = self.word(&field(5));
        let n = u64::from_be_bytes(c[8..16].try_into().unwrap());
        (0..n)
            .map(|i| {
                let nf = self.word(&at(&idx(i), &field(71)));
                (nf, self.word(&at(&nf, &field(69)))[31])
            })
            .collect()
    }
    /// `depositLabels`: the labels of the `poolDeposits` pages.
    fn labels(&self) -> Vec<Word> {
        let n = u64::from_be_bytes(self.word(&field(73))[24..].try_into().unwrap());
        let base = scaas_ua::keccak256(&field(73));
        (0..n).map(|i| self.word(&plus(&base, i))).collect()
    }
    fn blob(&self, ptr: &[u8]) -> Value {
        json!({"address": h32(ptr), "code": h32(&self.code[&ptr.to_vec()])})
    }
    /// The `poolLink` request of the spend at `index` for the reader `k`, the auditor key words of epoch `epoch` (the
    /// current key's slot at the token's epoch, else `auditorKeys[epoch]`).
    fn req(&self, k: &ZetherKey, index: u64, epoch: u64) -> Value {
        let z = |n: u8| field_of("zether", n);
        let s = at(&idx(index), &field(71));
        let nf = self.word(&s);
        let (lb, cb) = (at(&nf, &field(169)), at(&nf, &field(170)));
        let (lw, cw) = (self.word(&lb), self.word(&cb));
        let modes = self.word(&z(0));
        let current = u64::from(u32::from_be_bytes(modes[6..10].try_into().unwrap()));
        let key = if epoch == current {
            z(5)
        } else {
            at(&idx(epoch), &z(16))
        };
        let mut credit = vec![json!({"slot": h32(&cb), "word": h32(&cw)})];
        credit.extend(self.bytes_words(&plus(&cb, 1)).as_array().unwrap().clone());
        let mut v = json!({"family": "evm", "chainId": 31337, "chainUid": self.h["chainUid"],
            "token": self.h["token"], "block": 0, "psid": h32(&self.word(&z(6))), "ua": h32(&k.ua()),
            "index": index, "spendWords": [{"slot": h32(&s), "word": h32(&nf)}],
            "entrySecondAuditor": h32(&[0; 32]), "entrySecondAuditorMeta": h32(&[0; 32]),
            "linkWords": [{"slot": h32(&lb), "word": h32(&lw)}], "creditWords": credit,
            "modes": h32(&modes), "auditorKeyWords": self.bytes_words(&key),
            "tableBits": 18, "boundBits": self.h["boundBits"].as_u64().unwrap_or(20)});
        if lw[12..] != [0; 20] {
            v["linkBlob"] = self.blob(&lw[12..]);
        }
        if cw[12..] != [0; 20] {
            v["blob"] = self.blob(&cw[12..]);
        }
        v
    }
    /// The read of the spend at `index` by `k` with the key words of `epoch` and every label.
    fn read(&self, k: &ZetherKey, index: u64, epoch: u64) -> Result<LinkRead, Error> {
        k.pool_link_read(&self.req(k, index, epoch), &self.labels())
    }
}

/// `f`'s refusal: `Argument`, the key unused.
fn refused_before_the_key(what: &str, f: impl FnOnce() -> Result<LinkRead, Error>) {
    let before = vectors_key_uses();
    match f() {
        Ok(r) => panic!("{what}: read, not refused: {r:?}"),
        Err(e) => assert_eq!(e, Error::Argument, "{what}"),
    }
    assert_eq!(vectors_key_uses(), before, "{what}: the key unused");
}

/// The positive control: the landed records read by their auditor (epoch 0 by `X_AUD`, epoch 1 by `X_AUD2`): the
/// link's label is the spent deposit's; the copy's `w`; a non-zero payout without the copy `absent`; a genuine zero
/// payout with it 0; a public withdraw's link with no credit record.
#[test]
fn landed_links_and_copies_read_by_their_auditor() {
    let s = set("link_lineage");
    let (a, a2) = (auditor(X_AUD), auditor(X_AUD2));
    let labels = s.labels();
    assert_eq!(
        s.spends().iter().map(|x| x.1).collect::<Vec<_>>(),
        [3, 3, 3, 1, 3]
    );
    let want = [
        (LinkCredit::Value(250), 0),
        (LinkCredit::Absent, 0),
        (LinkCredit::Value(0), 0),
        (LinkCredit::Absent, 0),
        (LinkCredit::Value(120), 1),
    ];
    for (i, (credit, epoch)) in want.into_iter().enumerate() {
        let k = if epoch == 0 { &a } else { &a2 };
        let before = vectors_key_uses();
        let r = s.read(k, i as u64, epoch).unwrap();
        assert!(
            vectors_key_uses() > before,
            "{i}: a present record uses the key"
        );
        assert_eq!(r.nf, s.spends()[i].0);
        assert_eq!(
            (r.link, r.credit),
            (LinkLabel::Present(Some(labels[i])), credit),
            "spend {i}"
        );
    }
    // no label the caller holds matches: present, none
    let r = a.pool_link_read(&s.req(&a, 0, 0), &labels[1..]).unwrap();
    assert_eq!(r.link, LinkLabel::Present(None));
}

/// A link and a credit of another `keyEpoch` refused with the key unused (by the other epoch's handle with the records'
/// key words, and with its own epoch's key words); the epoch rule binds every present record.
#[test]
fn another_epoch_refused_before_the_key() {
    let s = set("link_lineage");
    let (a, a2) = (auditor(X_AUD), auditor(X_AUD2));
    refused_before_the_key("epoch 1 records, X_AUD, epoch 1's key", || s.read(&a, 4, 1));
    refused_before_the_key("epoch 1 records, X_AUD, its own key", || s.read(&a, 4, 0));
    refused_before_the_key("epoch 0 records, X_AUD2, epoch 0's key", || {
        s.read(&a2, 0, 0)
    });
    refused_before_the_key("epoch 0 records, X_AUD2, its own key", || s.read(&a2, 0, 1));
    refused_before_the_key("a link without a copy, X_AUD2", || s.read(&a2, 1, 0));
}

/// `auditorLink` off (`lineage_bundle`): a kind-3 spend with the copy and no link, at a non-zero epoch: link `absent`, `w`
/// (the zero link's epoch is no record); the same spend by the epoch-0 handle refused with the key unused, with the
/// records' key words or its own; an all-zero link with no credit record (a public withdraw) read by any handle with
/// no key use, beside a present link of another epoch refused: absence is read from the record.
#[test]
fn credit_without_link_read_under_its_own_epoch() {
    let s = set("lineage_bundle");
    let (a, a2) = (auditor(X_AUD), auditor(X_AUD2));
    let sp = s.spends();
    let hidden: Vec<u64> = (0..sp.len() as u64)
        .filter(|i| sp[*i as usize].1 == 3)
        .collect();
    assert_eq!(hidden.len(), 2);
    refused_before_the_key("the epoch-1 copy, X_AUD, epoch 1's key", || {
        s.read(&a, hidden[1], 1)
    });
    refused_before_the_key("the epoch-1 copy, X_AUD, its own key", || {
        s.read(&a, hidden[1], 0)
    });
    let r0 = s.read(&a, hidden[0], 0).unwrap();
    assert_eq!(
        (r0.link, r0.credit),
        (LinkLabel::Absent, LinkCredit::Value(250))
    );
    let r1 = s.read(&a2, hidden[1], 1).unwrap();
    assert_eq!(
        (r1.link, r1.credit),
        (LinkLabel::Absent, LinkCredit::Value(150))
    );
    let public = (0..sp.len() as u64)
        .find(|i| sp[*i as usize].1 == 1)
        .unwrap();
    for k in [&a, &a2] {
        let before = vectors_key_uses();
        let r = s.read(k, public, 0).unwrap();
        assert_eq!((r.link, r.credit), (LinkLabel::Absent, LinkCredit::Absent));
        assert_eq!(
            vectors_key_uses(),
            before,
            "nothing present: the key unused"
        );
    }
    let linked = set("link_lineage");
    refused_before_the_key("a present link of another epoch", || linked.read(&a, 4, 1));
}

/// A copy above the device's bound (`bound_bundle`, `boundBits` 20): `above bound`; at the bound, its `w`.
#[test]
fn copy_above_the_bound() {
    let s = set("bound_bundle");
    let a = auditor(X_AUD);
    let sp = s.spends();
    let got: Vec<LinkCredit> = (0..sp.len() as u64)
        .filter(|i| sp[*i as usize].1 == 3)
        .map(|i| s.read(&a, i, 0).unwrap().credit)
        .collect();
    assert_eq!(got, [LinkCredit::Value(1 << 20), LinkCredit::AboveBound]);
}

/// Record bytes beside the words, labels inside the words, and words of another spend: refused with the key unused.
#[test]
fn caller_bytes_beside_the_words_refused() {
    let s = set("link_lineage");
    let a = auditor(X_AUD);
    let ok = s.req(&a, 0, 0);
    let pt = h32(&[0u8; 128]);
    // the link record itself (its SSTORE2 data, 384 bytes) handed beside the words
    let rec = h32(&hx(&ok["linkBlob"]["code"])[1..]);
    for (f, x) in [
        ("cA", &pt),
        ("dA", &pt),
        ("cCp", &pt),
        ("linkRecord", &rec),
        ("record", &rec),
        ("credit", &pt),
        ("cWa", &pt),
        ("dWa", &pt),
        ("ct", &pt),
    ] {
        let mut v = ok.clone();
        v[f] = json!(x);
        refused_before_the_key(f, || a.pool_link_read(&v, &s.labels()));
    }
    let mut v = ok.clone();
    v["labels"] = json!([]);
    refused_before_the_key("labels inside the words", || a.pool_link_read(&v, &[]));
    let mut v = ok.clone();
    v["index"] = json!(1);
    refused_before_the_key("the words of another spend", || {
        a.pool_link_read(&v, &s.labels())
    });
    let mut v = ok;
    v["ua"] = json!(h32(&auditor(X_AUD2).ua()));
    refused_before_the_key("another reader's ua", || a.pool_link_read(&v, &s.labels()));
}

// --- `zetherPoolDepositRead` (ZAP-0074): the hidden deposits' copies over the same histories ---

impl Set {
    /// The `poolDeposit` request of the deposit at `index` for the reader `k`, its transfer's copy made at `epoch`
    /// (the chain keeps the epoch of a present copy alone; every one here is left out, its word 0).
    fn deposit_req(&self, k: &ZetherKey, index: u64, epoch: u64) -> Value {
        let z = |n: u8| field_of("zether", n);
        let ls = plus(&scaas_ua::keccak256(&field(73)), index);
        let label = self.word(&ls);
        let base = at(&label, &field(72));
        let one = |s: Word| json!({"slot": h32(&s), "word": h32(&self.word(&s))});
        let r = self.word(&plus(&base, 1));
        let ptr = self.word(&at(&r, &z(10)));
        let (modes, epoch) = (self.word(&z(0)), idx(epoch));
        let key = match epoch[28..] == modes[6..10] {
            true => z(5),
            false => at(&epoch, &z(16)),
        };
        let mut v = json!({"family": "evm", "chainId": 31337, "chainUid": self.h["chainUid"],
            "token": self.h["token"], "block": 0, "psid": h32(&self.word(&z(6))), "ua": h32(&k.ua()),
            "index": index, "labelWords": [one(ls)], "entrySecondAuditor": h32(&[0; 32]), "entrySecondAuditorMeta": h32(&[0; 32]),
            "depositWords": [one(base), one(plus(&base, 1)), one(plus(&base, 2))],
            "entryWords": self.bytes_words(&at(&r, &z(9))), "entryPtr": h32(&ptr),
            "modes": h32(&modes), "entryAuditorMeta": h32(&epoch), "entryAuditorUA": h32(&[0; 32]), "auditorKeyWords": self.bytes_words(&key),
            "tableBits": 18, "boundBits": 20});
        if ptr[12..] != [0; 20] {
            v["blob"] = self.blob(&ptr[12..]);
            v["memoWords"] = self.bytes_words(&at(&r, &z(11)));
        }
        v
    }

    /// Each deposit's position whose `source` is hidden.
    fn hidden(&self) -> Vec<u64> {
        let of = |l: &Word| self.word(&plus(&at(l, &field(72)), 2));
        let labels = self.labels();
        (0..labels.len() as u64)
            .filter(|i| of(&labels[*i as usize])[23] == 1)
            .collect()
    }
}

fn deposit_refused(what: &str, k: &ZetherKey, v: &Value) {
    let before = vectors_key_uses();
    let r = k.pool_deposit_read(v);
    assert_eq!(r.err(), Some(Error::Argument), "{what}");
    assert_eq!(vectors_key_uses(), before, "{what}: the key unused");
}

/// `v`'s inline record with `copy` (`C_a ‖ D_a`) in its leg to the pool's sink, its token's `auditorMode` at `mode`: the
/// histories' own deposits leave the copy out (`OPTIONAL`), and the read checks words, not the entry's proof.
fn with_copy(s: &Set, v: &Value, copy: &[u8], mode: u8) -> Value {
    let mut v = v.clone();
    let mut m = w32(&v["modes"]);
    m[10] = mode;
    v["modes"] = json!(h32(&m));
    // the shared auditor of its epoch; said so beside it where the token has a list (byte 26 of the modes)
    let mut meta = w32(&v["entryAuditorMeta"]);
    meta[31 - 5] = m[31 - 26];
    v["entryAuditorMeta"] = json!(h32(&meta));
    let words = v["entryWords"].as_array_mut().unwrap();
    let mut r: Vec<u8> = words[1..].iter().flat_map(|w| hx(&w["word"])).collect();
    let uid = w32(&s.h["chainUid"]);
    let token: [u8; 20] = hx(&s.h["token"]).try_into().unwrap();
    let sink = encode_point(&zether_prover::pool::h_pool(&uid, &token));
    let leg = r.windows(128).position(|w| w == sink).unwrap();
    r[leg + 384..leg + 640].copy_from_slice(copy);
    for (w, c) in words[1..].iter_mut().zip(r.chunks(32)) {
        w["word"] = json!(h32(c));
    }
    v
}

/// The copy of `amount` for the auditor `k`.
fn copy_for(k: &ZetherKey, amount: u64) -> Vec<u8> {
    let y = decode_point::<Bls12381>(&k.y()).unwrap();
    let ct = encrypt(&y, amount, &Fr::<Bls12381>::from(99u64)).unwrap();
    [encode_point(&ct.c), encode_point(&ct.d)].concat()
}

/// Every hidden deposit of the histories, spent or not, inline or by its SSTORE2 record: its own label, and `absent` with
/// the key unused, as the token's auditor is `OPTIONAL` and their copies are left out. A copy is read by its epoch's
/// auditor alone, a zero one too; above the device's bound is `above bound`, never `absent`.
#[test]
fn hidden_deposits_read_by_their_auditor() {
    let (a, a2) = (auditor(X_AUD), auditor(X_AUD2));
    let mut epochs = [0, 0];
    for name in ["lineage_bundle", "lineage_compact", "link_lineage"] {
        let s = set(name);
        let last = w32(&s.deposit_req(&a, 0, 0)["modes"])[9];
        for (i, epoch) in s.hidden().into_iter().flat_map(|i| [(i, 0), (i, last)]) {
            let (own, other) = if epoch == 0 { (&a, &a2) } else { (&a2, &a) };
            let v = s.deposit_req(own, i, u64::from(epoch));
            let before = vectors_key_uses();
            let want = (s.labels()[i as usize], LinkCredit::Absent);
            assert_eq!(own.pool_deposit_read(&v).unwrap(), want, "{name} {i}");
            assert_eq!(vectors_key_uses(), before, "absent: the key unused");
            epochs[usize::from(epoch)] += 1;
            if name == "lineage_compact" {
                continue;
            }
            for (amount, bound, want) in [
                (4_321, 20, LinkCredit::Value(4_321)),
                (0, 20, LinkCredit::Value(0)),
                (4_321, 1, LinkCredit::AboveBound),
            ] {
                let mut v = with_copy(&s, &v, &copy_for(own, amount), 1);
                v["boundBits"] = json!(bound);
                assert_eq!(own.pool_deposit_read(&v).unwrap().1, want, "{name} {i}");
            }
            let v = with_copy(
                &s,
                &s.deposit_req(other, i, u64::from(epoch)),
                &copy_for(other, 5),
                1,
            );
            deposit_refused("another epoch's auditor", other, &v);
        }
    }
    assert!(epochs[0] > 0 && epochs[1] > 0, "both epochs: {epochs:?}");
}

/// ABS-0016: `auditorRead` of the entry a hidden deposit is: its amount, with no recipient, as its leg pays the token's pool.
#[test]
fn auditor_read_of_a_hidden_deposit_names_no_recipient() {
    let (s, a) = (set("lineage_bundle"), auditor(X_AUD));
    let i = s.hidden()[0];
    let mut v = with_copy(&s, &s.deposit_req(&a, i, 0), &copy_for(&a, 250), 1);
    let r = w32(&v["depositWords"][1]["word"]);
    let base = at(&r, &field_of("zether", 18));
    let words = [0, 1, 2].map(|i| json!({"slot": h32(&plus(&base, i)), "word": h32(&[0; 32])}));
    v["taxWords"] = json!(words);
    let row = zether_prover::state::POOL_LAYOUT.iter();
    let row = row
        .clone()
        .find(|r| r.0 == "deposits[V].sendCounter")
        .unwrap();
    let w = w32(&v["depositWords"][2]["word"]);
    let counter = &w[32 - row.3 - row.4..32 - row.3];
    let counter = counter.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x));
    v["fromUA"] = v["depositWords"][0]["word"].clone();
    v["sendCounter"] = json!(counter);
    for k in ["index", "labelWords", "depositWords"] {
        v.as_object_mut().unwrap().remove(k);
    }
    let o = a.call("auditorRead", v.to_string().as_bytes()).unwrap();
    let o: Value = serde_json::from_str(&o).unwrap();
    assert_eq!(o["entryRef"], json!(h32(&r)));
    let legs = json!([{"toUA": null, "amount": "250"}]);
    assert_eq!(o["legs"], legs, "the pool is no recipient");
}

/// ZAP-0074: a copy left out under `FULL`, half a copy, any read under `NONE`, and words that do not belong together are
/// one refusal before the key.
#[test]
fn deposit_copy_refused_before_the_key() {
    let (s, a) = (set("lineage_bundle"), auditor(X_AUD));
    let i = s.hidden()[0];
    let (bare, copy) = (s.deposit_req(&a, i, 0), copy_for(&a, 250));
    let ok = with_copy(&s, &bare, &copy, 2);
    a.pool_deposit_read(&ok).unwrap();
    let half = [&copy[..128], &[0; 128][..]].concat();
    deposit_refused(
        "left out under FULL",
        &a,
        &with_copy(&s, &bare, &[0; 256], 1),
    );
    deposit_refused("half a copy", &a, &with_copy(&s, &bare, &half, 2));
    deposit_refused("no auditor", &a, &with_copy(&s, &bare, &copy, 0));
    deposit_refused(
        "no auditor, no copy",
        &a,
        &with_copy(&s, &bare, &[0; 256], 0),
    );

    let word_of = |v: &mut Value, k: &str, j: usize, f: &dyn Fn(&mut Word)| {
        let mut w = w32(&v[k][j]["word"]);
        f(&mut w);
        v[k][j]["word"] = json!(h32(&w));
    };
    let mut edits: Vec<(&str, Value)> = vec![];
    let mut edit = |what, k: &str, j, f: &dyn Fn(&mut Word)| {
        let mut v = ok.clone();
        word_of(&mut v, k, j, f);
        edits.push((what, v));
    };
    edit("another label", "labelWords", 0, &|w| w[31] ^= 1);
    edit("another depositor", "depositWords", 0, &|w| w[31] ^= 1);
    edit("another reference", "depositWords", 1, &|w| w[31] ^= 1);
    edit("another counter", "depositWords", 2, &|w| w[21] ^= 1);
    edit("a public source", "depositWords", 2, &|w| w[23] = 2);
    for (what, v) in &edits {
        deposit_refused(what, &a, v);
    }
    let next = s.deposit_req(&a, s.hidden()[1], 0);
    for k in ["index", "entryWords", "entryAuditorMeta", "entryAuditorUA"] {
        let mut v = ok.clone();
        v[k] = match k {
            "entryAuditorMeta" | "entryAuditorUA" => json!(h32(&idx(1))),
            _ => next[k].clone(),
        };
        deposit_refused(k, &a, &v);
    }
    // a transfer without a leg to the sink: the pool of another token
    let mut v = ok.clone();
    v["token"] = set("lineage_compact").h["token"].clone();
    deposit_refused("another token", &a, &v);
    // no ciphertext beside the words
    for k in ["cAud", "dAud", "entry", "fromUA", "sendCounter"] {
        let mut v = ok.clone();
        v[k] = json!(h32(&[0; 32]));
        deposit_refused(k, &a, &v);
    }
}

/// A copy the device has no memory to read is the call's fault, never the record's refusal: the spend's and the deposit's.
#[test]
fn device_fault_is_no_refusal() {
    let (s, a) = (set("bound_bundle"), auditor(X_AUD));
    let at = s.spends().iter().position(|x| x.1 == 3).unwrap() as u64;
    let bundle = set("lineage_bundle");
    let i = bundle.hidden()[0];
    let copy = copy_for(&a, 5);
    let mut deposit = with_copy(&bundle, &bundle.deposit_req(&a, i, 0), &copy, 1);
    // a size no test of this process holds in memory
    deposit["tableBits"] = json!(19);
    let mut link = s.req(&a, at, 0);
    link["tableBits"] = json!(19);
    zether_prover::elgamal::set_mem_available(Some(0));
    let got = (
        a.pool_link_read(&link, &s.labels()).err(),
        a.pool_deposit_read(&deposit).err(),
    );
    zether_prover::elgamal::set_mem_available(None);
    let fault = Some(Error::InternalFault);
    assert_eq!(got, (fault, fault));
}

/// The auditor's two reads by name (`zetherPoolLinkRead`, `zetherPoolDepositRead`), as the typed calls: a link with its
/// copy, a label the caller does not hold, no link, no copy, a copy above the bound; a deposit's copy and none.
#[test]
fn auditor_reads_by_name() {
    use scaas_ua::facade::zether_pool::cmd::{pool_call, PoolHandles};
    let a = auditor(X_AUD);
    let h = PoolHandles {
        zether: Some(&a),
        ..PoolHandles::default()
    };
    let ask = |cmd: &str, body: Value| {
        pool_body::decoded(cmd, &body, &[""], &[], |b| pool_call(cmd, b, &h))
    };
    let link = |s: &Set, i: u64, labels: &[Word]| {
        let words = s.req(&a, i, 0);
        let want = a.pool_link_read(&words, labels).unwrap();
        let hex: Vec<String> = labels.iter().map(|l| h32(l)).collect();
        let got = ask("zetherPoolLinkRead", json!({"words": words, "labels": hex}));
        assert_eq!(got["nf"], h32(&want.nf), "spend {i}");
        (got["link"].clone(), got["credit"].clone())
    };
    let s = set("link_lineage");
    let labels = s.labels();
    let at = |i: usize| json!({"present": h32(&labels[i])});
    assert_eq!(link(&s, 0, &labels), (at(0), json!({"value": 250})));
    assert_eq!(link(&s, 0, &labels[1..]).0, json!({"present": null}));
    assert_eq!(link(&s, 3, &labels), (at(3), json!("absent")));
    let s = set("bound_bundle");
    let above = (0..s.spends().len() as u64)
        .filter(|i| s.spends()[*i as usize].1 == 3)
        .nth(1)
        .unwrap();
    assert_eq!(link(&s, above, &s.labels()).1, json!("aboveBound"));

    let s = set("lineage_bundle");
    let i = s.hidden()[0];
    let bare = s.deposit_req(&a, i, 0);
    let copy = with_copy(&s, &bare, &copy_for(&a, 250), 2);
    for (words, amount) in [(bare, json!("absent")), (copy, json!({"value": 250}))] {
        let label = a.pool_deposit_read(&words).unwrap().0;
        assert_eq!(label, s.labels()[i as usize]);
        let got = ask("zetherPoolDepositRead", json!({"words": words}));
        assert_eq!(got, json!({"label": h32(&label), "amount": amount}));
    }
}
