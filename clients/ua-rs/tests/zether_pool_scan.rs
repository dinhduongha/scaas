// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 21: `poolScan` and `poolImport` (ZAP-0074, ZAP-0056's scan, ZAP-0054 "Importing a replacement
//! opening") over `smartcontracts/vectors/zether-pool/state.json`'s raw words, read at the pinned layout
//! (`smartcontracts/evm/test/v2/layout/namespaces.json`, `zetherPool`), and over pages built here where a history has no
//! such case (three sparse versions, a replaced leaf with an opening on each side). The seeds are `derivations.json`'s
//! (`ua/keys.json` `pq_kat` = a, `bip39_test` = b), each wallet's Zether UA `m/12381/60/0/7`. UNAUDITED.

use scaas_ua::facade::zether_pool::cmd::PoolHandles;
use scaas_ua::facade::zether_pool::wire::{request_check, PaymentRequest};
use scaas_ua::wallet::{
    zether_pool_view_import, DeliveryRecord, Error, ImportOut, KemRecordPair, PoolPages, ScanNote,
    ScanOut, ViewFull, ViewIncoming, ViewKeyNamed, Wallet, ZetherPoolSpend, ZetherPoolView,
    ZetherPoolViewHandle, POOL_MARK_IMPORTED, POOL_MARK_REOPENABLE,
};
use serde_json::{json, Value};
use std::collections::HashMap;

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

/// The `kemPkHash` the payer kept with request `r` (review E-9).
fn kept(r: &Value) -> [u8; 32] {
    hx(&r["kemPkHash"]).try_into().unwrap()
}
fn h0x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

/// The seed `id`'s wallet, kept for the test's life (a handle of a dropped wallet is revoked).
fn wallet(id: &str) -> &'static Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let k = read("vectors/ua/keys.json");
    let m = k["mnemonics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == id)
        .unwrap();
    Box::leak(Box::new(
        Wallet::from_mnemonic(
            m["words"].as_str().unwrap(),
            m["passphrase"].as_str().unwrap_or_default(),
        )
        .unwrap(),
    ))
}

const A: &str = "pq_kat";
const B: &str = "bip39_test";

fn zua(w: &Wallet) -> Word {
    w.zether_key(60, 0, 7).unwrap().ua()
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

fn pool(h: &Value) -> (Word, [u8; 20]) {
    (w32(&h["chainUid"]), hx(&h["token"]).try_into().unwrap())
}

fn spend(w: &Wallet, h: &Value) -> ZetherPoolSpend {
    let (c, t) = pool(h);
    w.zether_pool_spend(zua(w), c, t).unwrap()
}

/// A page set's words and created code, read at the pinned layout.
struct Set {
    words: HashMap<Word, Word>,
    code: HashMap<Vec<u8>, Vec<u8>>,
    next: u64,
    first: u64,
    end: u64,
}

fn set(h: &Value, name: &str) -> Set {
    let s = h["pageSets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == name)
        .unwrap_or_else(|| panic!("no page set {name}"));
    let pair = |p: &Value| (p[0].clone(), p[1].clone());
    Set {
        words: s["words"]
            .as_array()
            .unwrap()
            .iter()
            .map(pair)
            .map(|(k, v)| (w32(&k), w32(&v)))
            .collect(),
        code: s["code"]
            .as_array()
            .unwrap()
            .iter()
            .map(pair)
            .map(|(k, v)| (hx(&k), hx(&v)))
            .collect(),
        next: s["nextIndex"].as_u64().unwrap(),
        first: s["deliveryFirst"].as_u64().unwrap(),
        end: s["deliveryEnd"].as_u64().unwrap(),
    }
}

/// `scaas.zether.pool`'s field `n` (its namespace slot).
fn field(n: u8) -> Word {
    field_of("zetherPool", n)
}

/// The namespace `ns`'s field `n`.
fn field_of(ns: &str, n: u8) -> Word {
    let j = read("evm/test/v2/layout/namespaces.json");
    let mut root = w32(&j[ns]["root"]);
    assert_eq!(root[31], 0, "an ERC-7201 root");
    root[31] = n;
    root
}

/// `slot + n` (a struct's later slots).
fn plus(slot: &Word, n: u8) -> Word {
    let mut w = *slot;
    let (mut carry, mut i) = (u16::from(n), 32);
    while carry != 0 && i > 0 {
        i -= 1;
        let x = u16::from(w[i]) + carry;
        (w[i], carry) = ((x & 0xff) as u8, x >> 8);
    }
    w
}

/// `keccak256(key ‖ slot)`: a mapping's value at `key`.
fn at(key: &Word, slot: &Word) -> Word {
    scaas_ua::keccak256(&[&key[..], slot].concat())
}

fn idx(i: u64) -> Word {
    let mut k = [0u8; 32];
    k[24..].copy_from_slice(&i.to_be_bytes());
    k
}

impl Set {
    fn word(&self, slot: &Word) -> Word {
        *self.words.get(slot).unwrap_or(&[0; 32])
    }
    fn leaves(&self) -> Vec<Word> {
        let base = field(68);
        (0..self.next)
            .map(|i| self.word(&at(&idx(i), &base)))
            .collect()
    }
    /// The delivery records of ordinals `first..end`: leaf index (bytes 0-3) and pointer (bytes 4-23) of each word.
    fn deliveries(&self) -> Vec<(u64, Vec<u8>)> {
        let base = field(75);
        (self.first..self.end)
            .map(|i| {
                let w = self.word(&at(&idx(i), &base));
                let leaf = u32::from_be_bytes(w[28..].try_into().unwrap());
                (u64::from(leaf), self.code[&w[8..28].to_vec()].clone())
            })
            .collect()
    }
    /// `deposits[label]` (ZAP-0010): `depositor`, `ref`, `leafIndex`, `source`.
    fn record(&self, label: &Word) -> (Word, Word, u64, u8) {
        let b = at(label, &field(72));
        let w2 = self.word(&plus(&b, 2));
        let leaf = u32::from_be_bytes(w2[28..].try_into().unwrap());
        (
            self.word(&b),
            self.word(&plus(&b, 1)),
            u64::from(leaf),
            w2[23],
        )
    }
    /// A hidden deposit's salt: the first 16 bytes of the Zether layer's transfer record `R` at `entryRef`
    /// (`entries[entryRef]`, solc's long `bytes`, or by SSTORE2 at `entryPtrs[entryRef]`).
    fn r_salt(&self, entry_ref: &Word) -> [u8; 16] {
        let s = at(entry_ref, &field_of("zether", 9));
        let w = self.word(&s);
        if w != [0; 32] {
            assert_eq!(w[31] & 1, 1, "a long bytes value");
            return self.word(&scaas_ua::keccak256(&s))[..16]
                .try_into()
                .unwrap();
        }
        let p = self.word(&at(entry_ref, &field_of("zether", 10)));
        self.code[&p[12..].to_vec()][1..17].try_into().unwrap()
    }
    /// `spends[0..spendCount)` (the counters word's bytes 16-23).
    fn spends(&self) -> Vec<Word> {
        let c = self.word(&field(5));
        let n = u64::from_be_bytes(c[8..16].try_into().unwrap());
        let base = field(71);
        (0..n).map(|i| self.word(&at(&idx(i), &base))).collect()
    }
}

/// Owned pages for [`PoolPages`].
struct Pages {
    leaves: Vec<Word>,
    next: u64,
    records: Vec<(u64, Vec<u8>)>,
}

impl Pages {
    fn of(s: &Set) -> Pages {
        Pages {
            leaves: s.leaves(),
            next: s.next,
            records: s.deliveries(),
        }
    }
    fn with<T>(&self, f: impl FnOnce(&PoolPages<'_>) -> T) -> T {
        let d: Vec<DeliveryRecord<'_>> = self
            .records
            .iter()
            .map(|(i, c)| DeliveryRecord {
                leaf_index: *i,
                code: c,
            })
            .collect();
        f(&PoolPages {
            start: 0,
            leaves: &self.leaves,
            next_index: self.next,
            deliveries: &d,
        })
    }
}

/// The resend of the delivery record `(leaf, code)` as it stands, in ZAP-0076's form.
fn resend_of(h: &Value, leaf: u64, code: &[u8], version: u64) -> Value {
    let (c, t) = pool(h);
    json!({"chainUid": h0x(&c), "token": h0x(&t), "leafIndex": h0x(&leaf.to_be_bytes()),
        "kemVersion": h0x(&version.to_be_bytes()), "kemCt": h0x(&code[2..1602]),
        "sealedNote": h0x(&code[1602..1695])})
}

fn scan(h: &ZetherPoolSpend, p: &Pages, creator: bool, kept: &[String]) -> ScanOut {
    p.with(|pp| h.pool_scan(&[1], creator, pp, kept)).unwrap()
}

fn import(
    h: &ZetherPoolSpend,
    p: &Pages,
    r: &Value,
    kept: &[String],
) -> scaas_ua::wallet::Result<ImportOut> {
    p.with(|pp| h.pool_import(r, false, pp, kept))
}

/// The view handles of `h`: the full one and the per-version incoming one of version 1.
fn views(
    w: &Wallet,
    h: &ZetherPoolSpend,
) -> (ZetherPoolView<ViewFull>, ZetherPoolView<ViewIncoming>) {
    let rec = KemRecordPair {
        version: 1,
        kem_pk_hash: w.payment_kem_key(h.ua(), 1, 1).unwrap().kem_pk_hash(),
    };
    let export = |tier: u8, version: Option<u64>| {
        let shown = h
            .view_key_export(tier, version, &[], (tier == 2).then_some(&[1u64][..]), None)
            .unwrap();
        let b = h
            .view_key_export(
                tier,
                version,
                &[],
                (tier == 2).then_some(&[1u64][..]),
                Some(&shown.terms.check),
            )
            .unwrap()
            .bytes
            .unwrap()
            .to_vec();
        let named = ViewKeyNamed {
            ua: h.ua(),
            chain_uid: h.chain_uid(),
            token: h.token(),
            tier,
            scope: u8::from(version.is_some()),
            version,
        };
        zether_pool_view_import(&b, &named, &[rec]).unwrap().handle
    };
    let (ZetherPoolViewHandle::Full(f), ZetherPoolViewHandle::Incoming(i)) =
        (export(2, None), export(1, Some(1)))
    else {
        panic!("the tiers");
    };
    (f, i)
}

fn positions(n: &[ScanNote]) -> Vec<u64> {
    n.iter().map(|n| n.position).collect()
}

/// The answer of `out` beside `expect`'s notes `x` of one handle (review C-10): the same count, each note's position,
/// `v`, `label`, `k`, `kemVersion`, `passed`, and its nullifier where `x` names one (a spend the page set published).
fn answers(out: &ScanOut, x: &Value, what: &str) {
    let x = x.as_array().unwrap();
    assert_eq!(out.notes.len(), x.len(), "{what}: the notes");
    for (n, e) in out.notes.iter().zip(x) {
        assert_eq!(format!("{n:?}"), "ScanNote { .. }", "no amount printed");
        let got = json!({"position": n.position, "v": n.v, "label": h0x(&n.label), "k": n.k,
            "kemVersion": n.kem_version, "passed": n.passed,
            "nullifier": if e["nullifier"].is_null() { Value::Null } else { json!(h0x(&n.nullifier.unwrap())) }});
        assert_eq!(&got, e, "{what}");
    }
    assert_eq!(
        out.kept.len(),
        out.notes.len(),
        "{what}: one kept entry per note"
    );
    assert!(out.stale.is_empty(), "{what}: nothing stale");
}

/// `state.json`'s histories, page sets, `expect` handles and expected notes (review C-10).
const SETS: usize = 30;
const HANDLES: usize = 126;
const NOTES: usize = 1061;

/// Review C-10 (ZAP-0079): every page set of every history scanned whole by each handle its `expect` names (versions
/// `[1]`, the history's `creator`, no kept entries): the notes the writer stored from the prover's sealed notes, each
/// nullifier the page set published; the list's counts asserted.
#[test]
fn every_page_set_answers_its_expect() {
    let all = read("vectors/zether-pool/state.json");
    let hs = all["histories"].as_array().unwrap();
    let (mut sets, mut handles, mut notes) = (0, 0, 0);
    for h in hs {
        let (c, t) = pool(h);
        for s in h["pageSets"].as_array().unwrap() {
            let p = Pages::of(&set(h, s["name"].as_str().unwrap()));
            for e in s["expect"].as_array().unwrap() {
                let sp = wallet(e["seed"].as_str().unwrap())
                    .zether_pool_spend(w32(&e["ua"]), c, t)
                    .unwrap();
                let what = format!("{}/{} {} {}", h["name"], s["name"], e["seed"], e["ua"]);
                answers(
                    &scan(&sp, &p, h["creator"].as_bool().unwrap(), &[]),
                    &e["notes"],
                    &what,
                );
                (handles, notes) = (handles + 1, notes + e["notes"].as_array().unwrap().len());
            }
            sets += 1;
        }
    }
    assert_eq!((hs.len(), sets, handles, notes), (19, SETS, HANDLES, NOTES));
}

/// Controller call 1 of C-10: `many_imports` read as the wrappers read it through the door (a run there is one page of
/// `PAGE_MAX` leaves and its delivery records, `POOL_RUN_PAGES`), each call handed the box the one before returned: the
/// union of the calls' notes equals the whole read's, the last box holds every note, and the page set's `expect`.
#[test]
fn many_imports_in_parts_equals_the_whole_read() {
    const PAGE: usize = 100;
    let h = history("many_imports");
    let whole = Pages::of(&set(&h, "final"));
    let e = h["pageSets"][0]["expect"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| !e["notes"].as_array().unwrap().is_empty())
        .unwrap();
    let (c, t) = pool(&h);
    let sp = wallet(e["seed"].as_str().unwrap())
        .zether_pool_spend(w32(&e["ua"]), c, t)
        .unwrap();
    let (mut kept, mut union, mut parts) = (Vec::<String>::new(), ScanOut::default(), 0);
    for (i, page) in whole.leaves.chunks(PAGE).enumerate() {
        let start = (i * PAGE) as u64;
        let d: Vec<DeliveryRecord<'_>> = whole
            .records
            .iter()
            .filter(|(at, _)| (start..start + PAGE as u64).contains(at))
            .map(|(at, code)| DeliveryRecord {
                leaf_index: *at,
                code,
            })
            .collect();
        let p = PoolPages {
            start,
            leaves: page,
            next_index: whole.next,
            deliveries: &d,
        };
        let out = sp.pool_scan(&[1], false, &p, &kept).unwrap();
        assert!(out.stale.is_empty());
        union.notes.extend(out.notes);
        kept = out.kept;
        parts += 1;
    }
    assert_eq!(parts, 11, "1,026 leaves in pages of 100");
    let all = scan(&sp, &whole, false, &[]);
    assert_eq!(union.notes, all.notes, "the parts' union is the whole read");
    union.kept = kept;
    answers(&union, &e["notes"], "many_imports in parts");
}

#[test]
fn dummy_record_shows_nothing() {
    let h = history("dummy_lineage");
    let p = Pages::of(&set(&h, "unspent"));
    assert_eq!(p.records.len(), 2, "the dummy and the deposit for b");
    let out = scan(&spend(wallet(A), &h), &p, false, &[]);
    assert_eq!(
        out,
        ScanOut::default(),
        "the self-deposit's dummy opens under no own version"
    );
}

#[test]
fn incoming_handle_returns_no_nullifier_in_both_modes() {
    for (name, page_set, creator) in [
        ("import_lines", "unspent", false),
        ("creator_bundle", "final", true),
        // review D-4: CREATOR on a COMPACT token
        ("creator_compact", "final", true),
    ] {
        let h = history(name);
        let w = wallet(B);
        let s = spend(w, &h);
        let p = Pages::of(&set(&h, page_set));
        let mine = scan(&s, &p, creator, &[]);
        assert!(!mine.notes.is_empty(), "{name}: b's received note");
        let (full, inc) = views(w, &s);
        let f = p.with(|pp| full.pool_scan(&[1], creator, pp, &[])).unwrap();
        let i = p.with(|pp| inc.pool_scan(&[1], creator, pp, &[])).unwrap();
        assert_eq!(
            f.notes, mine.notes,
            "{name}: the full handle's nullifiers equal the spend handle's"
        );
        let no_nf: Vec<ScanNote> = mine
            .notes
            .iter()
            .map(|n| ScanNote {
                nullifier: None,
                ..*n
            })
            .collect();
        assert_eq!(i.notes, no_nf, "{name}: the incoming handle has none");
    }
}

#[test]
fn replacement_openings_valid_wrong_spent_duplicate() {
    let h = history("import_lines");
    let w = wallet(B);
    let s = spend(w, &h);
    let p = Pages::of(&set(&h, "unspent"));
    let (at, code) = p.records[0].clone();
    let r = resend_of(&h, at, &code, 1);
    // valid: accepted, its position and value the deposit's, kept as an imported entry
    let one = import(&s, &p, &r, &[]).unwrap();
    assert_eq!((one.note.position, one.note.v, one.note.k), (at, 1_000, 1));
    assert_eq!(one.kept.len(), 1);
    let read = s
        .kept_read(&[at], &one.kept, 0, &p.leaves, Some(p.next))
        .unwrap();
    assert_eq!(read.notes[0].mark, POOL_MARK_IMPORTED);
    // the same opening twice: one note, nothing added
    let two = import(&s, &p, &r, &one.kept).unwrap();
    assert_eq!((two.note, two.kept.clone()), (one.note, one.kept.clone()));
    // the scan and an import of one note: one note, merged by position
    let sc = scan(&s, &p, false, &[]);
    let merged = import(&s, &p, &r, &sc.kept).unwrap();
    assert_eq!(merged.kept, sc.kept, "the scan's entry holds the position");
    assert_eq!(merged.note, sc.notes[0]);
    let rescan = scan(&s, &p, false, &one.kept);
    assert_eq!(
        rescan.notes, sc.notes,
        "the imported entry and the record: one note"
    );
    assert_eq!(
        (rescan.kept.len(), &rescan.kept[0]),
        (2, &one.kept[0]),
        "no second entry for a position a live entry holds (the other record's beside it)"
    );
    // wrong position: the record's bytes named at the other record's index
    let other = p.records[1].0;
    let moved = resend_of(&h, other, &code, 1);
    assert!(import(&s, &p, &moved, &[]).is_err());
    // wrong amount: a note of another value sealed to b's request, named at the deposit's index
    let a = spend(wallet(A), &h);
    let req = request(w, &s, 1, 1);
    let sealed = a
        .seal_delivery(&req, 999, &[7; 32], false, 2, 0, false)
        .unwrap();
    let mut code2 = vec![0u8, 1];
    code2.extend_from_slice(&sealed.delivery.kem_ct);
    code2.extend_from_slice(&sealed.delivery.sealed_note);
    assert!(import(&s, &p, &resend_of(&h, at, &code2, 1), &[]).is_err());
    // spent: over `full`, the import's nullifier is among the spend records (followed, never a balance at its old value)
    let full = set(&h, "full");
    let pf = Pages::of(&full);
    let spent = import(&s, &pf, &r, &[]).unwrap();
    assert!(full.spends().contains(&spent.note.nullifier.unwrap()));
    // another pool: refused before any key
    let mut foreign = r.clone();
    foreign["token"] = json!(h0x(&[0x11; 20]));
    assert_eq!(import(&s, &p, &foreign, &[]).unwrap_err(), Error::Argument);
}

/// b's request of `version` at `k`, checked for b's pool.
fn request(w: &Wallet, s: &ZetherPoolSpend, version: u64, k: u32) -> PaymentRequest {
    let reg = w.payment_kem_key(s.ua(), 1, version).unwrap().kem_pk_hash();
    let f = s.issue_request(version, k, &reg).unwrap();
    request_check(&f, &s.chain_uid(), &s.token()).unwrap()
}

/// A delivery's record code.
fn code_of(d: &scaas_ua::wallet::Delivery) -> Vec<u8> {
    [&[0u8, 1][..], &d.kem_ct, &d.sealed_note, &d.creator_memo].concat()
}

/// Pages of the given leaves (from index 0) and records.
fn built(leaves: Vec<Word>, records: Vec<(u64, Vec<u8>)>) -> Pages {
    Pages {
        next: leaves.len() as u64,
        leaves,
        records,
    }
}

#[test]
fn scan_returns_the_opening_version() {
    let h = history("import_lines");
    let w = wallet(B);
    let s = spend(w, &h);
    let a = spend(wallet(A), &h);
    let req = request(w, &s, 7, 3);
    let sealed = a
        .seal_delivery(&req, 42, &[9; 32], false, 2, 0, false)
        .unwrap();
    let p = built(vec![sealed.leaf], vec![(0, code_of(&sealed.delivery))]);
    for versions in [[1u64, 7, 12], [12, 7, 1]] {
        let out = p.with(|pp| s.pool_scan(&versions, false, pp, &[])).unwrap();
        assert_eq!(
            out.notes.len(),
            1,
            "{versions:?}: the payment to the middle version found"
        );
        assert_eq!(
            (out.notes[0].kem_version, out.notes[0].k, out.notes[0].v),
            (Some(7), 3, 42)
        );
    }
    let none = p.with(|pp| s.pool_scan(&[1, 12], false, pp, &[])).unwrap();
    assert!(none.notes.is_empty(), "not found without its version");
    // review A-8 (ZAP-0074: the version of the key that opened): a kept note shown from the box when the versions
    // given do not hold its own has no version, never 0 (the value of `k = 0`)
    let kept = p.with(|pp| s.pool_scan(&[7], false, pp, &[])).unwrap().kept;
    let again = p
        .with(|pp| s.pool_scan(&[1, 12], false, pp, &kept))
        .unwrap();
    assert_eq!(again.notes.len(), 1, "the kept note shown");
    assert_eq!(
        again.notes[0].kem_version, None,
        "A-8: a kept note's version not among those given"
    );
    // the JSON door: `kemVersion` absent there, present when found
    let door = |versions: &[u64]| -> Value {
        let run = json!({"start": 0, "pages": [[h0x(&sealed.leaf)]], "nextIndex": 1,
            "deliveries": [{"leafIndex": 0, "code": h0x(&code_of(&sealed.delivery))}]});
        let body = json!({"versions": versions, "creator": false, "run": run, "entries": kept});
        let o = s
            .pool_call(
                "poolScan",
                body.to_string().as_bytes(),
                &PoolHandles::default(),
            )
            .unwrap();
        serde_json::from_str::<Value>(&o).unwrap()["notes"][0].clone()
    };
    assert_eq!(
        door(&[1, 12]).get("kemVersion"),
        None,
        "A-8: the door's kept note"
    );
    assert_eq!(door(&[7])["kemVersion"], 7, "the door's found version");
}

#[test]
fn replaced_leaf_drops_the_old_entry() {
    // state.json: index 1 holds a's hidden deposit for b in `first`, a's public self-deposit in `second`
    let h = history("replaced_leaf");
    let s = spend(wallet(B), &h);
    let first = Pages::of(&set(&h, "first"));
    let (at, code) = first.records[0].clone();
    assert_eq!(at, 1);
    let e = import(&s, &first, &resend_of(&h, at, &code, 1), &[]).unwrap();
    let second = Pages::of(&set(&h, "second"));
    let out = scan(&s, &second, false, &e.kept);
    assert_eq!(
        (out.notes.len(), out.kept.len(), out.stale.clone()),
        (0, 0, vec![1])
    );
    let control = scan(&s, &first, false, &e.kept);
    assert_eq!(
        positions(&control.notes),
        vec![1],
        "the control: the entry used under the first set"
    );
    assert_eq!(control.kept, e.kept);
    // built pages: two openings of index 0, each on its side; the old entry stale, the new opening no duplicate
    let w = wallet(B);
    let a = spend(wallet(A), &h);
    let req = request(w, &s, 1, 4);
    let (d1, d2) = (
        a.seal_delivery(&req, 5, &[1; 32], false, 2, 0, false)
            .unwrap(),
        a.seal_delivery(&req, 6, &[2; 32], false, 2, 1, false)
            .unwrap(),
    );
    let (p1, p2) = (built(vec![d1.leaf], vec![]), built(vec![d2.leaf], vec![]));
    let r1 = resend_of(&h, 0, &code_of(&d1.delivery), 1);
    let r2 = resend_of(&h, 0, &code_of(&d2.delivery), 1);
    let e1 = import(&s, &p1, &r1, &[]).unwrap();
    let i2 = import(&s, &p2, &r2, &e1.kept).unwrap();
    assert_eq!(i2.stale, vec![0], "the stale entry reported");
    assert_eq!(i2.note.v, 6, "the new leaf's opening accepted");
    assert_eq!(
        i2.kept.len(),
        1,
        "not called a duplicate: its own entry, the old one gone"
    );
    let again = scan(&s, &p2, false, &i2.kept);
    assert_eq!(again.notes.iter().map(|n| n.v).collect::<Vec<_>>(), vec![6]);
    let s2 = scan(&s, &p2, false, &e1.kept);
    assert_eq!(
        (s2.notes.len(), s2.kept.len(), s2.stale.clone()),
        (0, 0, vec![0])
    );
    let s1 = scan(&s, &p1, false, &e1.kept);
    assert_eq!(
        s1.notes.iter().map(|n| n.v).collect::<Vec<_>>(),
        vec![5],
        "the control"
    );
}

#[test]
fn import_never_displaces() {
    let h = history("import_lines");
    let w = wallet(B);
    let s = spend(w, &h);
    let a = spend(wallet(A), &h);
    let req = request(w, &s, 1, 5);
    let d: Vec<_> = (0..4u64)
        .map(|i| {
            a.seal_delivery(&req, 10 + i, &[3; 32], false, 2, i, false)
                .unwrap()
        })
        .collect();
    // the last one arrives by its record (a reopenable entry), the first three by resends, one after another
    let p = built(
        d.iter().map(|x| x.leaf).collect(),
        vec![(3, code_of(&d[3].delivery))],
    );
    let mut kept = scan(&s, &p, false, &[]).kept;
    assert_eq!(kept.len(), 1);
    for (i, x) in d.iter().take(3).enumerate() {
        let r = resend_of(&h, i as u64, &code_of(&x.delivery), 1);
        let out = import(&s, &p, &r, &kept).unwrap();
        assert!(out.stale.is_empty(), "no entry named as removed");
        assert_eq!(
            out.kept.len(),
            kept.len() + 1,
            "every import accepted and added"
        );
        kept = out.kept;
    }
    // each earlier entry handed back alone is still used: its note beside the record's (the reopenable one is the record's)
    for (i, e) in kept.iter().enumerate() {
        let one = scan(&s, &p, false, std::slice::from_ref(e));
        assert!(one.stale.is_empty() && one.kept[0] == *e, "entry {i}");
        assert_eq!(one.notes.len(), if i == 0 { 1 } else { 2 }, "entry {i}");
    }
    let all = scan(&s, &p, false, &kept);
    let mut by_position: Vec<(u64, u64)> = all.notes.iter().map(|n| (n.position, n.v)).collect();
    by_position.sort();
    assert_eq!(
        by_position,
        [(0, 10), (1, 11), (2, 12), (3, 13)],
        "every note, once"
    );
    let marks: Vec<u8> = (0..4u64)
        .map(|i| {
            s.kept_read(&[i], &kept, 0, &p.leaves, Some(p.next))
                .unwrap()
                .notes[0]
                .mark
        })
        .collect();
    assert_eq!(
        marks,
        [
            POOL_MARK_IMPORTED,
            POOL_MARK_IMPORTED,
            POOL_MARK_IMPORTED,
            POOL_MARK_REOPENABLE
        ]
    );
}

#[test]
fn import_returns_label_passed_k() {
    let h = history("import_lines");
    let w = wallet(B);
    let s = spend(w, &h);
    let p = Pages::of(&set(&h, "unspent"));
    let (at, code) = p.records[1].clone();
    let r = resend_of(&h, at, &code, 1);
    let found = scan(&s, &p, false, &[]).notes[1];
    let (full, inc) = views(w, &s);
    let on = |o: ImportOut| o.note;
    let a = on(import(&s, &p, &r, &[]).unwrap());
    let f = on(p.with(|pp| full.pool_import(&r, false, pp, &[])).unwrap());
    let i = on(p.with(|pp| inc.pool_import(&r, false, pp, &[])).unwrap());
    for n in [a, f, i] {
        assert_eq!(
            (n.position, n.v, n.label, n.passed, n.k, n.kem_version),
            (
                found.position,
                found.v,
                found.label,
                found.passed,
                found.k,
                found.kem_version
            )
        );
    }
    assert_eq!(
        a, found,
        "the spend handle's import returns what its scan returns"
    );
}

#[test]
fn import_returns_nullifier_on_spend_and_full_only() {
    let h = history("import_lines");
    let w = wallet(B);
    let s = spend(w, &h);
    let p = Pages::of(&set(&h, "unspent"));
    let (at, code) = p.records[0].clone();
    let r = resend_of(&h, at, &code, 1);
    let (full, inc) = views(w, &s);
    let a = import(&s, &p, &r, &[]).unwrap().note.nullifier;
    let f = p
        .with(|pp| full.pool_import(&r, false, pp, &[]))
        .unwrap()
        .note
        .nullifier;
    let i = p
        .with(|pp| inc.pool_import(&r, false, pp, &[]))
        .unwrap()
        .note
        .nullifier;
    assert!(a.is_some());
    assert_eq!(f, a);
    assert_eq!(i, None);
}

#[test]
fn import_returns_no_rho() {
    // the output's field set is closed: position, v, label, passed, k, kemVersion, nullifier; the box; the stale
    let h = history("import_lines");
    let s = spend(wallet(B), &h);
    let p = Pages::of(&set(&h, "unspent"));
    let (at, code) = p.records[0].clone();
    let o = import(&s, &p, &resend_of(&h, at, &code, 1), &[]).unwrap();
    let ImportOut { note, kept, stale } = o;
    let ScanNote {
        position: _,
        v: _,
        label: _,
        passed: _,
        k: _,
        kem_version: _,
        nullifier: _,
    } = note;
    let _ = (kept, stale);
    let dbg = format!("{note:?}");
    assert!(!dbg.contains("rho") && !dbg.contains("owner"), "{dbg}");
}

/// Under `vectors`: the record code, the leaf and the control's of a delivery that opens under the pages' leaf (its AAD)
/// but whose note does not rebuild that leaf with `a_k` of its sealed `k` (sealed for another owner word).
#[cfg(feature = "vectors")]
fn foreign_owner_seal(s: &ZetherPoolSpend, w: &Wallet, h: &Value, owner: &Word) -> (Vec<u8>, Word) {
    let (c, t) = pool(h);
    let pk = w.payment_kem_key(s.ua(), 1, 1).unwrap().kem_pk();
    let (ct, sn, leaf) = scaas_ua::wallet::vectors_seal_to(
        &pk, &[1; 32], &[2; 32], &c, &t, 7, &[3; 32], &[4; 32], false, 1, owner,
    )
    .unwrap();
    ([&[0u8, 1][..], &ct, &sn].concat(), leaf)
}

#[cfg(feature = "vectors")]
#[test]
fn scan_drops_an_opening_that_does_not_rebuild_its_leaf() {
    let h = history("import_lines");
    let w = wallet(B);
    let s = spend(w, &h);
    let (code, leaf) = foreign_owner_seal(&s, w, &h, &[5; 32]);
    assert!(scan(&s, &built(vec![leaf], vec![(0, code)]), false, &[])
        .notes
        .is_empty());
    // the control: the same seal for b's own `a_1` is accepted
    let (code, leaf) = foreign_owner_seal(&s, w, &h, &s.address(1, 1).unwrap());
    assert_eq!(
        scan(&s, &built(vec![leaf], vec![(0, code)]), false, &[])
            .notes
            .len(),
        1
    );
}

#[cfg(feature = "vectors")]
#[test]
fn import_refuses_an_opening_that_does_not_rebuild_its_leaf() {
    let h = history("import_lines");
    let w = wallet(B);
    let s = spend(w, &h);
    let (code, leaf) = foreign_owner_seal(&s, w, &h, &[5; 32]);
    let p = built(vec![leaf], vec![]);
    assert_eq!(
        import(&s, &p, &resend_of(&h, 0, &code, 1), &[]).unwrap_err(),
        Error::LeafMismatch
    );
}

/// Under `vectors` (the test proving keys): an imported entry handed to the proving call with the delivery record
/// withheld: the entry is found and the withdraw proved; a refused import leaves the box as it was.
#[cfg(feature = "vectors")]
#[test]
fn imported_entry_proves_without_the_record() {
    use scaas_ua::facade::zether_pool::keys::PoolKeys;
    use scaas_ua::facade::zether_pool::tree::TreeState;
    use scaas_ua::facade::zether_pool::typed::PoolDomain;
    use scaas_ua::wallet::{NoteOpening, WithdrawArgs, WithdrawPayout};
    let h = history("import_lines");
    let w = wallet(B);
    let s = spend(w, &h);
    let a = spend(wallet(A), &h);
    let req = request(w, &s, 1, 6);
    let d = a
        .seal_delivery(&req, 500, &[8; 32], false, 2, 0, false)
        .unwrap();
    let p = built(vec![d.leaf], vec![]);
    let r = resend_of(&h, 0, &code_of(&d.delivery), 1);
    let kept = import(&s, &p, &r, &[]).unwrap().kept;
    let mut bad = r.clone();
    bad["leafIndex"] = json!(h0x(&1u64.to_be_bytes()));
    assert!(
        import(&s, &p, &bad, &kept).is_err(),
        "a refused import: the caller's box is unchanged"
    );
    let (c, t) = pool(&h);
    let dom = PoolDomain {
        contract: t,
        chain_id: h["chainId"].as_u64().unwrap_or(31_337),
        chain_uid: c,
    };
    let page = d.leaf.to_vec();
    let pages = [&page[..]];
    let from = TreeState::empty();
    let mut small = [0u8; 32];
    small[31] = 7;
    let args = WithdrawArgs {
        domain: &dom,
        creator: false,
        auditor_link: false,
        auditor: None,
        index: 0,
        from: &from,
        pages: &pages,
        path: None,
        opening: NoteOpening::Kept {
            version: 1,
            entry: &kept[0],
        },
        association: None,
        payout: WithdrawPayout::Public { leg: 0 },
        recipient: small,
        amount: 100,
        relayer: small,
        fee: 0,
        valid_until_block: 1_000_000,
        payee: None,
    };
    let keys = PoolKeys::vectors_test_string();
    assert!(
        s.withdraw(&keys, &args, None).is_ok(),
        "the imported entry found by the proving call"
    );
}

// The payer's resend (R3-1, R4-2, R5-1): `import_lines`' two deposits of `a` for `b` (the public one on `b`'s request at
// `k` 1, the hidden one at `k` 2) and `creator_lines`' `passed` line (`a`'s hidden deposit for `b` under `CREATOR`).

/// A deposit for `b` as its payer rebuilds it from the state alone: the label's record, the value, the nonce found by
/// the label (as recovery finds it), the salt (a public deposit's `ref`, a hidden deposit's `R`), `b`'s request.
struct Paid {
    label: Word,
    at: u64,
    depositor: Word,
    source: u8,
    nonce: u64,
    salt: [u8; 16],
    v: u64,
    request: Value,
}

/// `b`'s note `n` of `h`'s page set `s` as its payer `a` finds it.
fn paid(h: &Value, s: &Set, n: &ScanNote) -> Paid {
    let (c, t) = pool(h);
    let (depositor, r, at, source) = s.record(&n.label);
    assert_eq!(at, n.position, "the label's record names the note's index");
    let src = if source == 1 {
        zether_prover::pool::DepositSource::Hidden
    } else {
        zether_prover::pool::DepositSource::Public
    };
    let nonce = (0..64)
        .find(|i| zether_prover::pool::label(&c, &t, &depositor, src, *i) == n.label)
        .expect("the label's nonce");
    let (salt, v) = if source == 2 {
        (
            r[8..24].try_into().unwrap(),
            u64::from_be_bytes(r[..8].try_into().unwrap()),
        )
    } else {
        (s.r_salt(&r), n.v)
    };
    let w = wallet(B);
    let b = spend(w, h);
    let reg = w.payment_kem_key(b.ua(), 1, 1).unwrap().kem_pk_hash();
    Paid {
        label: n.label,
        at,
        depositor,
        source,
        nonce,
        salt,
        v,
        request: b.issue_request(1, n.k, &reg).unwrap(),
    }
}

/// The payer `a`'s handle of the deposit's depositor (its native id or its Zether UA), derived from the seed.
fn payer(h: &Value, p: &Paid) -> ZetherPoolSpend {
    let (c, t) = pool(h);
    wallet(A).zether_pool_spend(p.depositor, c, t).unwrap()
}

fn rebuilt(p: &Paid) -> scaas_ua::wallet::ResendFrom<'static> {
    scaas_ua::wallet::ResendFrom::Deposit {
        v: p.v,
        source: p.source,
        nonce: p.nonce,
        salt: p.salt,
    }
}

/// `import_lines`' `unspent` pages and `b`'s two notes there (public, hidden).
fn lines() -> (Value, Pages, Vec<Paid>) {
    let h = history("import_lines");
    let s = set(&h, "unspent");
    let p = Pages::of(&s);
    let notes = scan(&spend(wallet(B), &h), &p, false, &[]).notes;
    let paid: Vec<Paid> = notes.iter().map(|n| paid(&h, &s, n)).collect();
    assert_eq!(
        paid.iter().map(|p| p.source).collect::<Vec<_>>(),
        [2, 1],
        "the public and the hidden deposit"
    );
    (h, p, paid)
}

/// The rebuild with no entry (a handle derived again from the seed), imported by the payee: accepted, its position and
/// value the deposit's; for the public and the hidden deposit. The product call.
#[test]
fn resend_rebuilt_without_an_entry_imports() {
    let (h, p, paid) = lines();
    let b = spend(wallet(B), &h);
    for d in &paid {
        let r = p
            .with(|pp| {
                payer(&h, d).pool_resend(
                    &d.request,
                    &kept(&d.request),
                    &rebuilt(d),
                    d.at,
                    pp,
                    false,
                )
            })
            .unwrap();
        assert!(r.stale.is_empty());
        let got = import(&b, &p, &r.resend, &[]).unwrap();
        assert_eq!(
            (got.note.position, got.note.v, got.note.label),
            (d.at, d.v, d.label),
            "source {}",
            d.source
        );
    }
}

/// The rebuild refused, nothing sealed: another value, over pages where the label's index holds another leaf, a request
/// changed in one byte (Task 11's checks fail) and the request of another address.
#[test]
fn resend_rebuild_refused() {
    let (h, p, paid) = lines();
    let w = wallet(B);
    let b = spend(w, &h);
    let reg = w.payment_kem_key(b.ua(), 1, 1).unwrap().kem_pk_hash();
    for d in &paid {
        let a = payer(&h, d);
        let go = |req: &Value, from: &scaas_ua::wallet::ResendFrom<'_>, p: &Pages| {
            p.with(|pp| a.pool_resend(req, &kept(&d.request), from, d.at, pp, false))
        };
        assert!(go(&d.request, &rebuilt(d), &p).is_ok(), "the control");
        let more = scaas_ua::wallet::ResendFrom::Deposit {
            v: d.v + 1,
            source: d.source,
            nonce: d.nonce,
            salt: d.salt,
        };
        assert_eq!(
            go(&d.request, &more, &p).err(),
            Some(Error::Argument),
            "another value"
        );
        let mut moved = Pages {
            leaves: p.leaves.clone(),
            next: p.next,
            records: p.records.clone(),
        };
        moved.leaves[d.at as usize] = [0x01; 32];
        assert_eq!(
            go(&d.request, &rebuilt(d), &moved).err(),
            Some(Error::Argument),
            "another leaf"
        );
        let other = b.issue_request(1, 5, &reg).unwrap();
        assert_eq!(
            go(&other, &rebuilt(d), &p).err(),
            Some(Error::Argument),
            "another address"
        );
        let mut changed = d.request.clone();
        let mut kh = hx(&changed["kemPkHash"]);
        kh[0] ^= 1;
        changed["kemPkHash"] = json!(h0x(&kh));
        assert!(
            go(&changed, &rebuilt(d), &p).is_err(),
            "a request changed in one byte"
        );
        // review E-9 (ZAP-0076): the leaf binds `a_k` only; a request of the same `a_k` and `k` with another key and its
        // own hash passes every request check, and only the kept `kemPkHash` refuses it
        let other_key = w.payment_kem_key(b.ua(), 1, 2).unwrap();
        let mut swapped = d.request.clone();
        swapped["kemPk"] = json!(h0x(&other_key.kem_pk()));
        swapped["kemPkHash"] = json!(h0x(&other_key.kem_pk_hash()));
        assert!(request_check(&swapped, &a.chain_uid(), &a.token()).is_ok());
        assert_eq!(
            go(&swapped, &rebuilt(d), &p).err(),
            Some(Error::Argument),
            "E-9: a resend sealed to another key than the kept request's"
        );
    }
}

/// The depositor's outgoing entry of `d` built with `salt` (the landed build's, or another build's of one label).
#[cfg(feature = "vectors")]
fn outgoing(a: &ZetherPoolSpend, d: &Paid, salt: &[u8; 16]) -> (String, Word) {
    let req = request_check(&d.request, &a.chain_uid(), &a.token()).unwrap();
    let rho = a.vectors_rho(d.source, d.nonce, salt, &req.a_k()).unwrap();
    a.vectors_keep(
        scaas_ua::wallet::POOL_MARK_OUTGOING,
        scaas_ua::wallet::POOL_POSITION_UNKNOWN,
        d.v,
        &d.label,
        &rho,
        false,
        req.k(),
        &req.a_k(),
    )
    .unwrap()
}

/// The resend from the depositor's entry and the kept request, imported by the payee; the rebuild from a handle
/// derived again, byte-equal (fixed `m`, `e`) to the entry's; for the public and the hidden deposit. The entry with the
/// request of another address refused.
#[cfg(feature = "vectors")]
#[test]
fn resend_from_the_entry_equals_the_rebuild() {
    use scaas_ua::wallet::ResendFrom;
    let (h, p, paid) = lines();
    let w = wallet(B);
    let b = spend(w, &h);
    let (m, e) = ([0x6d; 32], [0x65; 32]);
    for d in &paid {
        let a = payer(&h, d);
        let (entry, _) = outgoing(&a, d, &d.salt);
        let entries = [entry];
        let from_entry = p
            .with(|pp| {
                a.vectors_pool_resend(
                    &d.request,
                    &kept(&d.request),
                    &ResendFrom::Entries(&entries),
                    d.at,
                    pp,
                    false,
                    &m,
                    &e,
                )
            })
            .unwrap();
        assert!(from_entry.stale.is_empty());
        let got = import(&b, &p, &from_entry.resend, &[]).unwrap();
        assert_eq!((got.note.position, got.note.v), (d.at, d.v));
        let again = payer(&h, d);
        let from_seed = p
            .with(|pp| {
                again.vectors_pool_resend(
                    &d.request,
                    &kept(&d.request),
                    &rebuilt(d),
                    d.at,
                    pp,
                    false,
                    &m,
                    &e,
                )
            })
            .unwrap();
        assert_eq!(
            from_seed.resend, from_entry.resend,
            "source {}: one opening",
            d.source
        );
        let reg = w.payment_kem_key(b.ua(), 1, 1).unwrap().kem_pk_hash();
        let other = b.issue_request(1, 5, &reg).unwrap();
        assert_eq!(
            p.with(|pp| a.pool_resend(
                &other,
                &kept(&other),
                &ResendFrom::Entries(&entries),
                d.at,
                pp,
                false
            ))
            .err(),
            Some(Error::Argument),
            "the entry with the request of another address"
        );
    }
}

/// R5-1: the public deposit's label built twice (`import_lines`' `unlanded` build and the landed one): both entries
/// handed, in either order, the build that did not land reported stale by its own name `(label, leaf)` and the landed
/// one resends; the landed one alone: nothing stale.
#[cfg(feature = "vectors")]
#[test]
fn label_built_twice_reports_the_unlanded_entry_by_its_name() {
    use scaas_ua::wallet::ResendFrom;
    let (h, p, paid) = lines();
    let d = &paid[0];
    let a = payer(&h, d);
    let (landed, _) = outgoing(&a, d, &d.salt);
    let (unlanded, its_leaf) = outgoing(&a, d, &[0x55; 16]);
    assert_eq!(a.outgoing_name(&unlanded).unwrap(), (d.label, its_leaf));
    let (m, e) = ([0x6d; 32], [0x65; 32]);
    let go = |entries: &[String]| {
        p.with(|pp| {
            a.vectors_pool_resend(
                &d.request,
                &kept(&d.request),
                &ResendFrom::Entries(entries),
                d.at,
                pp,
                false,
                &m,
                &e,
            )
        })
        .unwrap()
    };
    let alone = go(std::slice::from_ref(&landed));
    assert!(
        alone.stale.is_empty(),
        "the landed one alone: nothing stale"
    );
    for both in [
        [landed.clone(), unlanded.clone()],
        [unlanded.clone(), landed.clone()],
    ] {
        let r = go(&both);
        assert_eq!(
            r.stale,
            vec![(d.label, its_leaf)],
            "the unlanded build by its own name"
        );
        assert_eq!(r.resend, alone.resend, "the landed one resends");
    }
}

/// Under `CREATOR`, the resend made with no entry: `creator_lines`' `passed` deposit rebuilt from the seed and the
/// state, imported by the payee.
#[test]
fn resend_under_creator_without_an_entry() {
    let h = history("creator_lines");
    let s = set(&h, "run1");
    let p = Pages::of(&s);
    let b = spend(wallet(B), &h);
    let notes = scan(&b, &p, true, &[]).notes;
    let at = h["lines"]["passed"][0].as_u64().unwrap();
    let n = notes
        .iter()
        .find(|n| n.position == at)
        .expect("the passed line's deposit");
    let d = paid(&h, &s, n);
    let r = p
        .with(|pp| {
            payer(&h, &d).pool_resend(&d.request, &kept(&d.request), &rebuilt(&d), d.at, pp, true)
        })
        .unwrap();
    let got = p
        .with(|pp| b.pool_import(&r.resend, true, pp, &[]))
        .unwrap();
    assert_eq!((got.note.position, got.note.v), (at, d.v));
}

/// Review A-3 (ZAP-0053: `lock()` revokes; CLI-UAL-0009): after the wallet's lock a scan with no kept entry answers
/// `KeyRevoked`, never "no note", with records to open and with none; the same scan before the lock finds the two notes
/// (the control).
#[test]
fn scan_after_lock_is_revoked() {
    let h = history("import_lines");
    let w = wallet(B);
    let pb = Pages::of(&set(&h, "unspent"));
    let s = spend(w, &h);
    assert_eq!(scan(&s, &pb, false, &[]).notes.len(), 2, "the control");
    w.lock();
    assert_eq!(
        pb.with(|pp| s.pool_scan(&[1], false, pp, &[])).err(),
        Some(Error::KeyRevoked),
        "a locked handle's scan"
    );
    // no record to open: the lock is still read before the records, never "no note"
    let none = built(pb.leaves.clone(), vec![]);
    assert_eq!(
        none.with(|pp| s.pool_scan(&[1], false, pp, &[])).err(),
        Some(Error::KeyRevoked),
        "a locked handle's scan of no record"
    );
}

/// Review cx-F-8 (ZAP-0074): two entries at one position and mark, the old leaf's (stale) and the new leaf's: the scan
/// shows the entry `kept_read` validated, in both input orders, and reports the other stale.
#[test]
fn display_shows_the_validated_entry_in_both_orders() {
    let h = history("replaced_leaf");
    let w = wallet(B);
    let s = spend(w, &h);
    let a = spend(wallet(A), &h);
    let req = request(w, &s, 1, 4);
    let (d1, d2) = (
        a.seal_delivery(&req, 5, &[1; 32], false, 2, 0, false)
            .unwrap(),
        a.seal_delivery(&req, 6, &[2; 32], false, 2, 1, false)
            .unwrap(),
    );
    let (p1, p2) = (built(vec![d1.leaf], vec![]), built(vec![d2.leaf], vec![]));
    let e1 = import(&s, &p1, &resend_of(&h, 0, &code_of(&d1.delivery), 1), &[]).unwrap();
    let e2 = import(&s, &p2, &resend_of(&h, 0, &code_of(&d2.delivery), 1), &[]).unwrap();
    let (old, new) = (e1.kept[0].clone(), e2.kept[0].clone());
    for (name, kept) in [
        ("stale first", vec![old.clone(), new.clone()]),
        ("valid first", vec![new.clone(), old.clone()]),
    ] {
        let out = scan(&s, &p2, false, &kept);
        assert_eq!(
            out.notes.iter().map(|n| n.v).collect::<Vec<_>>(),
            vec![6],
            "{name}: the validated entry shown"
        );
        assert_eq!(out.stale, vec![0], "{name}");
    }
}

/// Re-review FR1-4 (ZAP-0076): a scan builds each own version's payment KEM key once per call, never once per record:
/// seed A's handle reads B's records (none of them its own) with three versions its store does not hold.
#[cfg(feature = "vectors")]
#[test]
fn scan_builds_each_versions_key_once() {
    let h = history("import_lines");
    let pb = Pages::of(&set(&h, "unspent"));
    assert!(pb.records.len() >= 2, "the records");
    let a = spend(wallet(A), &h);
    let before = scaas_ua::wallet::KemKeyPair::vectors_builds();
    let out = pb
        .with(|pp| a.pool_scan(&[41, 42, 43], false, pp, &[]))
        .unwrap();
    assert!(out.notes.is_empty(), "none of B's records is A's");
    assert_eq!(
        scaas_ua::wallet::KemKeyPair::vectors_builds() - before,
        3,
        "FR1-4: one key built per version and call"
    );
    // the recovery's record loop opens through the same per-call keys
    let before = scaas_ua::wallet::KemKeyPair::vectors_builds();
    let out = pb
        .with(|pp| {
            a.pool_recover(
                &scaas_ua::wallet::RecoverInput {
                    creator: false,
                    group: false,
                    pages: PoolPages { ..*pp },
                    words: &[],
                    delivery_first: None,
                    delivery_count: None,
                    deposits: &[],
                    spends: &[],
                    public_nonce_first: 0,
                    public_nonces: 0,
                    transfers: &[],
                    credits: &[],
                    zether_y: None,
                    versions: &[41, 42, 43],
                    entries: &[],
                },
                None,
            )
        })
        .unwrap();
    assert!(out.lines.is_empty(), "none of B's records is A's");
    assert_eq!(
        scaas_ua::wallet::KemKeyPair::vectors_builds() - before,
        3,
        "FR1-4: the recovery builds one key per version and call"
    );
}
