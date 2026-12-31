// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 22: `poolRecover` (ZAP-0053 "Recovery from the seed and state alone", ZAP-0074) over
//! `smartcontracts/vectors/zether-pool/state.json`'s raw words, read at the pinned layout
//! (`smartcontracts/evm/test/v2/layout/namespaces.json`, `zetherPool` and `zether`). The seeds are `derivations.json`'s
//! (`ua/keys.json` `pq_kat` = a, `bip39_test` = b), each wallet's Zether UA `m/12381/60/0/7`, its native id the EVM key
//! of account 0. The page-set reader is Task 21's (`zether_pool_scan.rs`), copied. UNAUDITED.

use scaas_ua::wallet::{
    zether_pool_view_import, DeliveryRecord, KemRecordPair, KeptEntry, LineEnd, LineRoot, Network,
    PoolAmount, PoolDepositRecord, PoolPages, PoolSpendRecord, ReceivedCredit, RecoverInput,
    RecoverOut, RecoveredLine, RecoveredSpend, ViewFull, ViewKeyNamed, Wallet, ZetherPoolSpend,
    ZetherPoolView, ZetherPoolViewHandle, POOL_MARK_HEAD, POOL_MARK_HEAD_UNKNOWN,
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
    count: u64,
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
        count: s["deliveryCount"].as_u64().unwrap(),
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
    start: u64,
    leaves: Vec<Word>,
    next: u64,
    records: Vec<(u64, Vec<u8>)>,
}

impl Pages {
    fn of(s: &Set) -> Pages {
        Pages {
            start: 0,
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
            start: self.start,
            leaves: &self.leaves,
            next_index: self.next,
            deliveries: &d,
        })
    }
}

/// The pool's records of a page set, read at the pinned layout: every `depositLabels` record, every spend record,
/// `poolNonce(ua)`, and the UA's own transfers to the sink (`R` and, on commit-reveal, the memo, by each hidden
/// deposit's `entryRef`, its counter found by its label).
struct Records {
    deposits: Vec<PoolDepositRecord>,
    spends: Vec<PoolSpendRecord>,
}

impl Set {
    fn bytes_at(&self, slot: &Word) -> Vec<u8> {
        let w = self.word(slot);
        if w[31] & 1 == 0 {
            return w[..usize::from(w[31] / 2)].to_vec();
        }
        let n = (u64::from_be_bytes(w[24..].try_into().unwrap()) / 2) as usize;
        let base = scaas_ua::keccak256(slot);
        (0..n.div_ceil(32))
            .flat_map(|i| self.word(&plus_n(&base, i as u64)))
            .take(n)
            .collect()
    }
    fn records(&self) -> Records {
        let labels = field(73);
        let n = u64::from_be_bytes(self.word(&labels)[24..].try_into().unwrap());
        let base = scaas_ua::keccak256(&labels);
        let deposits = (0..n)
            .map(|i| {
                let label = self.word(&plus_n(&base, i));
                let (depositor, reference, leaf_index, source) = self.record(&label);
                PoolDepositRecord {
                    label,
                    depositor,
                    reference,
                    leaf_index,
                    source,
                }
            })
            .collect();
        let spends = self
            .spends()
            .into_iter()
            .map(|nf| PoolSpendRecord {
                nf,
                record: self.word(&at(&nf, &field(69))),
                w_memo: self.word(&at(&nf, &field(70))),
                second: None,
            })
            .collect();
        Records { deposits, spends }
    }
    fn pool_nonce(&self, ua: &Word) -> u64 {
        u64::from_be_bytes(self.word(&at(ua, &field(74)))[24..].try_into().unwrap())
    }
    /// The words of the `bytes` at `slot` (zether-prover `state`'s form): its length slot, then its data slots.
    fn bytes_words(&self, slot: &Word) -> Value {
        let w = self.word(slot);
        let n = if w[31] & 1 == 1 {
            (u64::from_be_bytes(w[24..].try_into().unwrap()) / 2) as usize
        } else {
            0
        };
        let base = scaas_ua::keccak256(slot);
        let data = (0..n.div_ceil(32) as u64).map(|i| plus_n(&base, i));
        Value::Array(
            std::iter::once(*slot)
                .chain(data)
                .map(|x| json!({"slot": h32(&x), "word": h32(&self.word(&x))}))
                .collect(),
        )
    }
    /// The UA's own transfers behind its hidden deposits, each as zether-prover `state`'s `recoverTransfer` words
    /// request (the entry by each hidden deposit's `entryRef`, its counter found by its label; the token's `psid`,
    /// `modes` and the key words of the entry's recorded auditor, ABS-0008).
    fn transfers(&self, h: &Value, ua: &Word, r: &Records) -> Vec<Value> {
        let (c, t) = pool(h);
        let z = |n: u8| field_of("zether", n);
        r.deposits
            .iter()
            .filter(|d| d.source == 1 && d.depositor == *ua)
            .map(|d| {
                let nonce = (0..64)
                    .find(|n| {
                        zether_prover::pool::label(
                            &c,
                            &t,
                            ua,
                            zether_prover::pool::DepositSource::Hidden,
                            *n,
                        ) == d.label
                    })
                    .expect("the deposit's counter");
                let e = d.reference;
                let ptr = self.word(&at(&e, &z(10)));
                let modes = self.word(&z(0));
                let (epoch, aud) = (self.word(&at(&e, &z(17))), self.word(&at(&e, &z(24))));
                let key = if aud != [0; 32] {
                    plus(&at(&aud, &z(20)), 1)
                } else if epoch[28..] == modes[6..10] {
                    z(5)
                } else {
                    at(&idx(u64::from(u32::from_be_bytes(epoch[28..].try_into().unwrap()))), &z(16))
                };
                let mut v = json!({"family": "evm", "chainId": 31337, "chainUid": h32(&c),
                    "token": format!("0x{}", hex::encode(t)), "block": 0, "psid": h32(&self.word(&z(6))),
                    "ua": h32(ua), "fromUA": h32(ua), "sendCounter": nonce,
                    "entrySecondAuditor": h32(&[0; 32]), "entrySecondAuditorMeta": h32(&[0; 32]),
                    "entryWords": self.bytes_words(&at(&e, &z(9))), "entryPtr": h32(&ptr),
                    "modes": h32(&modes), "entryAuditorMeta": h32(&epoch), "entryAuditorUA": h32(&aud), "auditorKeyWords": self.bytes_words(&key),
                    "tableBits": 18, "boundBits": h["boundBits"].as_u64().unwrap_or(20)});
                if ptr != [0; 32] {
                    v["blob"] = json!({"address": format!("0x{}", hex::encode(&ptr[12..])),
                        "code": format!("0x{}", hex::encode(&self.code[&ptr[12..].to_vec()]))});
                    v["memoWords"] = self.bytes_words(&at(&e, &z(11)));
                }
                v
            })
            .collect()
    }
}

impl Set {
    /// The credits to the key `y` of the kind-3 spends `spends` (ZAP-0053 (3)), each as zether-prover `state`'s
    /// `poolCredit` words request: the word of `poolCredits[nf]`, its `record` bytes' words and, by pointer, the code.
    /// Which credit is `y`'s is public (`R_w`'s first point).
    fn credits(&self, h: &Value, ua: &Word, y: &[u8], spends: &[PoolSpendRecord]) -> Vec<Value> {
        let (c, t) = pool(h);
        spends
            .iter()
            .filter(|s| s.record[31] == 3)
            .filter_map(|s| {
                let b = at(&s.nf, &field(170));
                let w0 = self.word(&b);
                let ptr = &w0[12..];
                let rw = if ptr == [0; 20] {
                    self.bytes_at(&plus(&b, 1))
                } else {
                    self.code[&ptr.to_vec()][1..].to_vec()
                };
                if rw.get(..y.len()) != Some(y) {
                    return None;
                }
                let mut words = vec![json!({"slot": h32(&b), "word": h32(&w0)})];
                words.extend(self.bytes_words(&plus(&b, 1)).as_array().unwrap().clone());
                let mut v = json!({"family": "evm", "chainId": 31337, "chainUid": h32(&c),
                    "token": format!("0x{}", hex::encode(t)), "block": 0,
                    "psid": h32(&self.word(&field_of("zether", 6))), "ua": h32(ua), "nf": h32(&s.nf),
                    "entrySecondAuditor": h32(&[0; 32]), "entrySecondAuditorMeta": h32(&[0; 32]),
                    "creditWords": words, "tableBits": 18, "boundBits": h["boundBits"].as_u64().unwrap_or(20)});
                if ptr != [0; 20] {
                    v["blob"] = json!({"address": format!("0x{}", hex::encode(ptr)),
                        "code": format!("0x{}", hex::encode(&self.code[&ptr.to_vec()]))});
                }
                Some(v)
            })
            .collect()
    }
}

fn h32(w: &Word) -> String {
    format!("0x{}", hex::encode(w))
}

fn plus_n(slot: &Word, n: u64) -> Word {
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

#[allow(clippy::too_many_arguments)]
/// A run over a whole page set for `ua` on the spend handle `sp`; `hidden` the UA's Zether key reads its deposits.
fn recover(
    w: &Wallet,
    sp: &ZetherPoolSpend,
    h: &Value,
    s: &Set,
    creator: bool,
    group: bool,
    zether: bool,
    entries: &[String],
) -> RecoverOut {
    run_over(
        w,
        sp,
        h,
        s,
        creator,
        group,
        zether,
        entries,
        &Opt::default(),
    )
}

/// A run's changes from the whole page set: the spend records given (else the set's), one leaf word replaced, the
/// leaf pages starting at `from` and ending below `upto`, the delivery input (first ordinal, count, records; else the
/// set's).
#[derive(Default)]
struct Opt<'f> {
    /// The run on this full view handle (else on the spend handle).
    full: Option<&'f ZetherPoolView<ViewFull>>,
    spends: Option<Vec<PoolSpendRecord>>,
    edit: Option<(u64, Word)>,
    from: u64,
    upto: Option<u64>,
    delivery: Option<Delivery>,
    /// The public nonce window (else from 0, `poolNonce(ua)` of them).
    nonce_first: u64,
    nonces: Option<u64>,
    /// Leaf words named by index.
    words: Vec<(u64, Word)>,
    /// No input of any root (no deposit record, nonce, transfer or credit): a continuation.
    rootless: bool,
    /// The payment KEM versions (else version 1).
    versions: Option<Vec<u64>>,
}

type Delivery = (Option<u64>, Option<u64>, Vec<(u64, Vec<u8>)>);

#[allow(clippy::too_many_arguments)]
fn run_over(
    w: &Wallet,
    sp: &ZetherPoolSpend,
    h: &Value,
    s: &Set,
    creator: bool,
    group: bool,
    zether: bool,
    entries: &[String],
    o: &Opt<'_>,
) -> RecoverOut {
    try_run_over(w, sp, h, s, creator, group, zether, entries, o).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn try_run_over(
    w: &Wallet,
    sp: &ZetherPoolSpend,
    h: &Value,
    s: &Set,
    creator: bool,
    group: bool,
    zether: bool,
    entries: &[String],
    o: &Opt<'_>,
) -> scaas_ua::wallet::Result<RecoverOut> {
    let ua = sp.ua();
    let mut p = Pages::of(s);
    if let Some((i, x)) = o.edit {
        p.leaves[i as usize] = x;
    }
    if let Some(u) = o.upto {
        p.leaves.truncate(u as usize);
    }
    p.leaves.drain(..o.from as usize);
    p.start = o.from;
    let (first, count) = match &o.delivery {
        Some((f, c, d)) => {
            p.records = d.clone();
            (*f, *c)
        }
        None => (Some(s.first), Some(s.count)),
    };
    let mut r = s.records();
    if let Some(x) = &o.spends {
        r.spends = x.clone();
    }
    if o.rootless {
        r.deposits = Vec::new();
    }
    let transfers = s.transfers(h, &ua, &r);
    let key = w.zether_key(60, 0, 7).unwrap();
    let y = key.y();
    // the credits to the wallet's Zether UA (a native id's handle has none)
    let credits = if ua == key.ua() && !o.rootless {
        s.credits(h, &ua, &y, &r.spends)
    } else {
        Vec::new()
    };
    p.with(|pp| {
        let input = RecoverInput {
            creator,
            group,
            pages: *pp,
            words: &o.words,
            delivery_first: first,
            delivery_count: count,
            deposits: &r.deposits,
            spends: &r.spends,
            public_nonce_first: o.nonce_first,
            public_nonces: if o.rootless {
                0
            } else {
                o.nonces.unwrap_or_else(|| s.pool_nonce(&ua))
            },
            transfers: &transfers,
            credits: &credits,
            zether_y: Some(&y),
            versions: o.versions.as_deref().unwrap_or(&[1]),
            entries,
        };
        assert_eq!(format!("{input:?}"), "RecoverInput { .. }");
        match o.full {
            Some(f) => f.pool_recover(&input),
            None => sp.pool_recover(&input, zether.then_some(&key)),
        }
    })
}

fn ws(l: &RecoveredLine) -> Vec<(u8, PoolAmount)> {
    l.spends.iter().map(|s| (s.kind, s.w)).collect()
}

const V: u64 = 1_000;

/// ZAP-0053 (1)-(2) on a `LINEAGE` token, BUNDLE and COMPACT (the commit-reveal deposit's `v` by the prover's pool
/// branch): seed a's own line (a hidden self-deposit, two partial withdraws) followed to its live note with its head
/// kept; the hidden-amount withdraw's `w` from `wMemo`; a's hidden deposit for b `Outgoing` from the seed alone (the
/// rebuild ran and gave another leaf; a single-seed UA: never `Unattributed`).
#[test]
fn lineage_lines_on_bundle_and_compact() {
    let a = wallet(A);
    for name in ["lineage_bundle", "lineage_compact"] {
        let h = history(name);
        let s = set(&h, "final");
        let out = recover(a, &spend(a, &h), &h, &s, false, false, true, &[]);
        let own: Vec<&RecoveredLine> = out
            .lines
            .iter()
            .filter(|l| l.outcome == LineRoot::Own)
            .collect();
        assert_eq!(
            own.len(),
            2,
            "{name}: the own line and the credit's line: {out:?}"
        );
        let l = own[0];
        assert_eq!(l.v, PoolAmount::Value(V), "{name}: the hidden deposit's v");
        assert_eq!(
            ws(l),
            vec![(1, PoolAmount::Value(300)), (1, PoolAmount::Value(200))],
            "{name}"
        );
        assert_eq!(
            l.live_v,
            PoolAmount::Value(V - 500),
            "{name}: the live note"
        );
        let LineEnd::Live(head) = l.end else {
            panic!("{name}: {l:?}")
        };
        assert_eq!(head, l.spends[1].change_index);
        let kept: Vec<_> = out.kept.iter().filter(|k| k.root == l.root).collect();
        assert_eq!(
            kept.len(),
            1,
            "{name}: one head per line followed past a spend"
        );
        assert_eq!((kept[0].position, kept[0].mark), (head, POOL_MARK_HEAD));
        let c = own[1];
        assert_eq!(
            ws(c),
            vec![(3, PoolAmount::Value(250))],
            "{name}: w from wMemo"
        );
        assert_eq!(c.live_v, PoolAmount::Value(V - 250), "{name}");
        let o: Vec<&RecoveredLine> = out
            .lines
            .iter()
            .filter(|l| l.outcome == LineRoot::Outgoing)
            .collect();
        assert_eq!(o.len(), 1, "{name}: a's hidden deposit for b: {out:?}");
        assert_eq!(
            (o[0].v, o[0].end),
            (PoolAmount::Value(V), LineEnd::Untraversed),
            "{name}"
        );
        assert!(
            out.lines
                .iter()
                .all(|l| l.outcome != LineRoot::Unattributed),
            "{name}: a single-seed UA"
        );
    }
}

/// The payee's side (ZAP-0053 (3)): b's received note found by its delivery and its line live; b's own hidden
/// self-deposit spent by a hidden-amount withdraw (a credit to a), followed.
#[test]
fn received_note_and_own_line_of_the_payee() {
    let b = wallet(B);
    let h = history("lineage_bundle");
    let s = set(&h, "final");
    let out = recover(b, &spend(b, &h), &h, &s, false, false, true, &[]);
    let r: Vec<&RecoveredLine> = out
        .lines
        .iter()
        .filter(|l| matches!(l.outcome, LineRoot::Received { kem_version: 1 }))
        .collect();
    assert_eq!(r.len(), 1, "{out:?}");
    assert_eq!(
        (r[0].v, r[0].k, r[0].end),
        (PoolAmount::Value(V), 1, LineEnd::Live(r[0].root.unwrap()))
    );
    let own = out
        .lines
        .iter()
        .find(|l| l.outcome == LineRoot::Own)
        .expect("b's own line");
    assert_eq!(ws(own), vec![(3, PoolAmount::Value(150))]);
}

/// A native id's public deposit restored by the same wallet's handle of that id, and its ragequit (ZAP-0053; Codex
/// L3L4 A-1): the line ends at the ragequit with the note's value.
#[test]
fn native_id_public_deposit_and_its_ragequit() {
    let a = wallet(A);
    let h = history("lineage_bundle");
    let s = set(&h, "final");
    let nat = a.native_key(Network::Evm, 0, None).unwrap();
    let mut id = [0u8; 32];
    id[12..]
        .copy_from_slice(&hex::decode(nat.address().unwrap().trim_start_matches("0x")).unwrap());
    let (c, t) = pool(&h);
    let sp = a.zether_pool_spend(id, c, t).unwrap();
    let out = recover(a, &sp, &h, &s, false, false, false, &[]);
    assert_eq!(out.lines.len(), 1, "{out:?}");
    let l = &out.lines[0];
    assert_eq!(
        (l.outcome, l.v, l.end),
        (LineRoot::Own, PoolAmount::Value(V), LineEnd::Ragequit)
    );
    assert_eq!(ws(l), vec![(2, PoolAmount::Value(V))]);
}

/// The full-record amount held to the device's bound (CTR-ZTH-0019, D-10; `boundBits` 20): a's hidden self-deposit of
/// 2^20 recovered and followed as own; the one of 2^20 + 1 `above bound`, `Undetermined` (no rebuild ran: never
/// `Outgoing`, R3-3), its record kept in the output.
#[test]
fn amount_at_and_above_the_bound() {
    let a = wallet(A);
    let h = history("bound_bundle");
    let s = set(&h, "final");
    let out = recover(a, &spend(a, &h), &h, &s, false, false, true, &[]);
    assert!(
        out.lines
            .iter()
            .any(|l| l.outcome == LineRoot::Own && l.v == PoolAmount::Value(1 << 20)),
        "{out:?}"
    );
    let above: Vec<_> = out
        .lines
        .iter()
        .filter(|l| l.v == PoolAmount::AboveBound)
        .collect();
    let unspent: Vec<_> = above.iter().filter(|l| l.spends.is_empty()).collect();
    assert_eq!(unspent.len(), 1, "2^20 + 1, unspent: {out:?}");
    assert_eq!(
        unspent[0].outcome,
        LineRoot::Undetermined,
        "an unrun rebuild is no mismatch"
    );
    assert_eq!(unspent[0].end, LineEnd::Untraversed);
    // the two deposits of 2^21, each spent by a hidden-amount withdraw: own once their nullifiers are in the spend
    // pages, followed as lines of unknown value (`w` unverified), a head of unknown value kept for each
    for l in above.iter().filter(|l| !l.spends.is_empty()) {
        assert_eq!(l.outcome, LineRoot::Own, "{l:?}");
        assert!(matches!(l.spends[0].w, PoolAmount::Unverified(_)), "{l:?}");
        assert_eq!(l.live_v, PoolAmount::AboveBound);
        let k = out
            .kept
            .iter()
            .find(|k| k.root == l.root)
            .expect("its head");
        assert_eq!(k.mark, POOL_MARK_HEAD_UNKNOWN);
    }
}

/// `recover_returns_no_secret`: the output's field set is closed and listed (every struct destructured with no rest
/// pattern, every outcome value matched); a value the run returns is never the note's `ρ`, the handle's `nk` or an
/// owner address.
#[test]
fn recover_returns_no_secret() {
    let a = wallet(A);
    let h = history("lineage_bundle");
    let s = set(&h, "final");
    let sp = spend(a, &h);
    let out = recover(a, &sp, &h, &s, false, false, true, &[]);
    let RecoverOut {
        lines,
        kept,
        stale,
        credits,
        taxed,
        paid,
    } = &out;
    assert!(taxed.is_empty() && paid.is_empty(), "no taxed payment");
    assert!(stale.is_empty());
    assert_eq!(credits.len(), 2, "a's two credits");
    let mut words: Vec<Word> = Vec::new();
    for l in lines {
        let RecoveredLine {
            root: _,
            from: _,
            label,
            v,
            passed: _,
            k: _,
            outcome,
            spends,
            end,
            live_v,
            // secret-derived (`poolScan`'s class), so apart from the public words: no spend record names it yet
            nullifier,
        } = l;
        words.extend(*label);
        if let Some(nf) = nullifier {
            assert!(s.records().spends.iter().all(|x| x.nf != *nf));
            assert_ne!(*nf, sp.address(0, 0).unwrap());
        }
        for x in [v, live_v] {
            match x {
                PoolAmount::Value(_)
                | PoolAmount::Unknown
                | PoolAmount::AboveBound
                | PoolAmount::Unverified(_) => {}
            }
        }
        match outcome {
            LineRoot::Own
            | LineRoot::Received { .. }
            | LineRoot::Outgoing
            | LineRoot::Unattributed
            | LineRoot::Undetermined
            | LineRoot::Continued => {}
        }
        match end {
            LineEnd::Live(_)
            | LineEnd::Ragequit
            | LineEnd::NotFollowed
            | LineEnd::Untraversed
            | LineEnd::Waiting(_) => {}
        }
        for RecoveredSpend {
            nf,
            kind: _,
            change_index: _,
            w: _,
            fee: _,
            second,
        } in spends
        {
            assert!(second.is_none());
            words.push(*nf);
        }
    }
    for ReceivedCredit { nf, w: _, second } in credits {
        assert!(second.is_none());
        words.push(*nf);
    }
    for k in kept {
        assert_eq!(
            k.entry.len(),
            scaas_ua::wallet::POOL_ENTRY_LEN,
            "a sealed entry of the fixed length"
        );
    }
    let a0 = sp.address(0, 0).unwrap();
    assert!(!words.contains(&a0), "no owner address");
    // the labels are public and the nullifiers the spend records'; nothing else is a word of the output
    let r = s.records();
    for x in &words {
        assert!(r.deposits.iter().any(|d| d.label == *x) || r.spends.iter().any(|s| s.nf == *x));
    }
}

fn outcomes(out: &RecoverOut) -> Vec<LineRoot> {
    let mut o: Vec<LineRoot> = out.lines.iter().map(|l| l.outcome).collect();
    o.sort_by_key(|x| format!("{x:?}"));
    o
}

/// A group UA's deposits (ZAP-0053; Codex L3L4 A-2, R2-3): its counters are shared, so a deposit this seed cannot
/// rebuild and its box does not attribute is `Unattributed`, never outgoing. On the msig M: member A's restore finds its
/// own self-deposit, member B's deposit on A's request received, B's self-deposit and B's deposit for a's Zether UA
/// unattributed; member B's restore the mirror (A's request paid by B: unattributed from B's seed alone). The group-key
/// UA G's self-deposit is own for the seed that built it.
#[test]
fn group_ua_deposits_unattributed() {
    let (a, b) = (wallet(A), wallet(B));
    let h = history("group_uas");
    let s = set(&h, "final");
    let (c, t) = pool(&h);
    let m = w32(&h["msig"]);
    let run = |w: &Wallet, ua: Word| {
        let sp = w.zether_pool_spend(ua, c, t).unwrap();
        recover(w, &sp, &h, &s, false, true, false, &[])
    };
    let rec = LineRoot::Received { kem_version: 1 };
    let (u, own) = (LineRoot::Unattributed, LineRoot::Own);
    let sorted = |mut v: Vec<LineRoot>| {
        v.sort_by_key(|x| format!("{x:?}"));
        v
    };
    assert_eq!(
        outcomes(&run(a, m)),
        sorted(vec![own, rec, u, u]),
        "member A"
    );
    assert_eq!(outcomes(&run(b, m)), sorted(vec![own, u, u, u]), "member B");
    let g = run(a, w32(&h["group"]));
    assert_eq!(outcomes(&g), vec![own], "G's self-deposit");
}

/// ARCH-POS-0013: a ciphertext the caller chose tells the caller nothing. a's genuine record with `C_out` moved (`+ G`:
/// within the bound and consistent; `+ [2^21]G`: above the bound), handed as a raw `entry` field or as the words of a
/// slot that is not the named entry's: each refused alike (`Argument`, before the key), the two forgeries
/// indistinguishable. Control: the genuine words give the deposit's `v`.
#[test]
fn caller_ciphertext_not_from_the_slots_tells_nothing() {
    use zether_prover::curve::{decode_point, encode_point, generator, point_len, Bls12381};
    let a = wallet(A);
    let h = history("lineage_bundle");
    let s = set(&h, "final");
    let sp = spend(a, &h);
    let r = s.records();
    let words = s.transfers(&h, &sp.ua(), &r).remove(0);
    let e = &r
        .deposits
        .iter()
        .find(|d| d.source == 1 && d.depositor == sp.ua())
        .unwrap()
        .reference;
    let rec = s.bytes_at(&at(e, &field_of("zether", 9)));
    let p = point_len::<Bls12381>();
    let forged = |k: u32| {
        let mut g = generator::<Bls12381>();
        for _ in 0..k {
            g = g + g;
        }
        let c = decode_point::<Bls12381>(&rec[16 + p..16 + 2 * p]).unwrap() + g;
        let mut f = rec.clone();
        f[16 + p..16 + 2 * p].copy_from_slice(&encode_point::<Bls12381>(&c));
        f
    };
    // the bytes `b` as a long-form `bytes` at `slot`
    let words_of = |slot: Word, b: &[u8]| {
        let mut len = [0u8; 32];
        len[24..].copy_from_slice(&(2 * b.len() as u64 + 1).to_be_bytes());
        let base = scaas_ua::keccak256(&slot);
        let mut l = vec![json!({"slot": h32(&slot), "word": h32(&len)})];
        for (i, c) in b.chunks(32).enumerate() {
            let mut w = [0u8; 32];
            w[..c.len()].copy_from_slice(c);
            l.push(json!({"slot": h32(&plus_n(&base, i as u64)), "word": h32(&w)}));
        }
        Value::Array(l)
    };
    let key = a.zether_key(60, 0, 7).unwrap();
    let run = |t: Value| {
        Pages::of(&s).with(|pp| {
            sp.pool_recover(
                &RecoverInput {
                    creator: false,
                    group: false,
                    pages: *pp,
                    words: &[],
                    delivery_first: None,
                    delivery_count: None,
                    deposits: &r.deposits,
                    spends: &r.spends,
                    public_nonce_first: 0,
                    public_nonces: 0,
                    transfers: &[t],
                    credits: &[],
                    zether_y: None,
                    versions: &[],
                    entries: &[],
                },
                Some(&key),
            )
        })
    };
    let genuine = run(words.clone()).unwrap();
    assert_eq!(
        genuine.lines[0].v,
        PoolAmount::Value(V),
        "control: the slots' record"
    );
    for k in [0, 21] {
        let f = forged(k);
        let mut raw = words.clone();
        raw["entry"] = json!(format!("0x{}", hex::encode(&f)));
        let mut elsewhere = words.clone();
        elsewhere["entryWords"] = words_of(at(&[0x42; 32], &field_of("zether", 9)), &f);
        assert_eq!(
            run(raw),
            Err(scaas_ua::wallet::Error::Argument),
            "raw entry, C_out + [2^{k}]G"
        );
        assert_eq!(
            run(elsewhere),
            Err(scaas_ua::wallet::Error::Argument),
            "another slot, C_out + [2^{k}]G"
        );
    }
}

/// R2-4: on `dummy_lineage` (a hidden self-deposit with a dummy delivery), scan plus recovery show the note once: the
/// dummy record opens for no version, and the recovery's own line is the only one at that position.
#[test]
fn dummy_delivery_shows_the_note_once() {
    let a = wallet(A);
    let h = history("dummy_lineage");
    for name in ["unspent", "spent"] {
        let s = set(&h, name);
        let sp = spend(a, &h);
        let out = recover(a, &sp, &h, &s, false, false, true, &[]);
        let scanned = Pages::of(&s)
            .with(|pp| sp.pool_scan(&[1], false, pp, &[]))
            .unwrap();
        let mut at: Vec<u64> = out.lines.iter().filter_map(|l| l.root).collect();
        at.extend(scanned.notes.iter().map(|n| n.position));
        let mut u = at.clone();
        u.sort_unstable();
        u.dedup();
        assert_eq!(
            u.len(),
            at.len(),
            "{name}: one note per position: {out:?} {scanned:?}"
        );
        assert_eq!(
            out.lines
                .iter()
                .filter(|l| l.outcome == LineRoot::Own)
                .count(),
            1,
            "{name}"
        );
    }
}

/// The kept entries of a run, as the next run's box.
fn box_of(out: &RecoverOut) -> Vec<String> {
    out.kept.iter().map(|k| k.entry.clone()).collect()
}

fn is_head(mark: u8) -> bool {
    mark == POOL_MARK_HEAD || mark == POOL_MARK_HEAD_UNKNOWN
}

/// R3-2, R4-4 (the runs): each line of `import_lines` with more than one spend (b's three zero-value withdraws and its
/// imported note spent twice; a's above-bound self-deposit spent twice, a line of unknown value) followed in runs of one
/// spend record each, every run given the box the run before returned, its one record and the whole pages, and none of
/// the line's earlier records: the spends together, the end and the live value equal the whole run's, and every run
/// returns one head of the fixed length for the line (red while a run needs the line's past: the second run fails).
#[test]
fn lines_across_one_record_runs() {
    let h = history("import_lines");
    let s = set(&h, "full");
    for (id, zether, n) in [(B, false, 2), (A, true, 1)] {
        let w = wallet(id);
        let sp = spend(w, &h);
        let whole = recover(w, &sp, &h, &s, false, false, zether, &[]);
        let lines: Vec<&RecoveredLine> =
            whole.lines.iter().filter(|l| l.spends.len() > 1).collect();
        assert_eq!(lines.len(), n, "{id}: {whole:?}");
        for l in lines {
            one_record_runs(w, &sp, &h, &s, false, zether, l, None);
        }
    }
    // R4-4 on a full handle: a's above-bound self-deposit (a line of unknown value there too) in runs of one record
    let a = wallet(A);
    let sp = spend(a, &h);
    let f = full_of(a, &sp);
    let o = Opt {
        full: Some(&f),
        ..Opt::default()
    };
    let whole = run_over(a, &sp, &h, &s, false, false, false, &[], &o);
    let lines: Vec<&RecoveredLine> = whole.lines.iter().filter(|l| l.spends.len() > 1).collect();
    assert!(!lines.is_empty(), "{whole:?}");
    for l in lines {
        one_record_runs(a, &sp, &h, &s, false, false, l, Some(&f));
    }
}

/// `l`'s spends followed in runs of one spend record each, every run given the box the run before returned, its one
/// record and the whole pages, and none of the line's earlier records: the spends together, the end, the live value
/// and the outcome equal `l`'s, and every run returns one head of the fixed length for the line.
#[allow(clippy::too_many_arguments)]
fn one_record_runs(
    w: &Wallet,
    sp: &ZetherPoolSpend,
    h: &Value,
    s: &Set,
    creator: bool,
    zether: bool,
    l: &RecoveredLine,
    full: Option<&ZetherPoolView<ViewFull>>,
) {
    let all = s.records().spends;
    let (mut b, mut got, mut last) = (Vec::new(), Vec::new(), None);
    for x in &l.spends {
        let o = Opt {
            spends: Some(all.iter().filter(|r| r.nf == x.nf).copied().collect()),
            full,
            ..Opt::default()
        };
        let out = run_over(w, sp, h, s, creator, false, zether, &b, &o);
        let ll = out
            .lines
            .iter()
            .find(|y| y.root == l.root)
            .unwrap_or_else(|| panic!("the line at {:?}: {out:?}", l.root));
        got.extend(ll.spends.iter().copied());
        let heads: Vec<_> = out
            .kept
            .iter()
            .filter(|k| k.root == l.root && is_head(k.mark))
            .collect();
        assert_eq!(heads.len(), 1, "one head per run: {out:?}");
        assert_eq!(heads[0].entry.len(), scaas_ua::wallet::POOL_ENTRY_LEN);
        b = box_of(&out);
        last = Some(ll.clone());
    }
    let last = last.unwrap();
    assert_eq!(got, l.spends, "the line at {:?}", l.root);
    assert_eq!(
        (last.end, last.live_v, last.outcome),
        (l.end, l.live_v, l.outcome)
    );
}

/// R5-3, R4-5, R2-2 (the discarded checkpoints): the box of a whole run over `full` handed to a run over `lastAbsent`
/// (each line's last spend gone) and over `importedAbsent` (both spends of the imported line gone): every head of an
/// absent spend stale (its index at or above the leaf count), nothing derived from it, the lines equal to a run with no
/// box over the pages now given. On the imported line the first spend is still canonical in `lastAbsent`, so its root
/// stays spent; in `importedAbsent` it is live again.
#[test]
fn heads_over_a_discarded_checkpoint_are_stale() {
    let h = history("import_lines");
    let full = set(&h, "full");
    for (id, zether) in [(B, false), (A, true)] {
        let w = wallet(id);
        let sp = spend(w, &h);
        let whole = recover(w, &sp, &h, &full, false, false, zether, &[]);
        let b = box_of(&whole);
        assert!(!b.is_empty(), "{id}: heads kept");
        for name in ["lastAbsent", "importedAbsent"] {
            let s = set(&h, name);
            let fresh = recover(w, &sp, &h, &s, false, false, zether, &[]);
            let boxed = recover(w, &sp, &h, &s, false, false, zether, &b);
            assert_eq!(
                boxed.stale.len(),
                b.len(),
                "{id} {name}: every head stale: {boxed:?}"
            );
            assert_eq!(boxed.lines, fresh.lines, "{id} {name}");
            assert!(
                boxed.kept.iter().all(|k| !b.contains(&k.entry)),
                "{id} {name}: none returned"
            );
        }
    }
    // b's imported line (its note spent twice in `full`): once in `lastAbsent`, unspent in `importedAbsent`
    let b = wallet(B);
    let sp = spend(b, &h);
    let whole = recover(b, &sp, &h, &full, false, false, false, &[]);
    let imported = whole
        .lines
        .iter()
        .find(|l| l.spends.len() == 2)
        .unwrap()
        .root;
    for (name, n) in [("lastAbsent", 1), ("importedAbsent", 0)] {
        let out = recover(b, &sp, &h, &set(&h, name), false, false, false, &[]);
        let l = out.lines.iter().find(|l| l.root == imported).unwrap();
        assert_eq!(l.spends.len(), n, "{name}: {l:?}");
    }
}

/// A head whose position now holds another leaf word (b's head, a's head of unknown value): dropped (`stale`), nothing
/// derived from it, the result that of a run with no box; a head whose word the run was not given (the pages start past
/// it): returned as it was, not advanced, not stale.
#[test]
fn head_leaf_word_checked() {
    let h = history("import_lines");
    let s = set(&h, "full");
    for (id, zether, mark) in [
        (B, false, POOL_MARK_HEAD),
        (A, true, POOL_MARK_HEAD_UNKNOWN),
    ] {
        let w = wallet(id);
        let sp = spend(w, &h);
        let whole = recover(w, &sp, &h, &s, false, false, zether, &[]);
        let head = whole.kept.iter().find(|k| k.mark == mark).unwrap();
        let o = Opt {
            edit: Some((head.position, s.leaves()[0])),
            ..Opt::default()
        };
        let e = [head.entry.clone()];
        let boxed = run_over(w, &sp, &h, &s, false, false, zether, &e, &o);
        let fresh = run_over(w, &sp, &h, &s, false, false, zether, &[], &o);
        assert_eq!(boxed.stale, vec![head.position], "{id}: {boxed:?}");
        assert_eq!(boxed.lines, fresh.lines, "{id}");
        let o = Opt {
            from: s.next,
            ..Opt::default()
        };
        let out = run_over(w, &sp, &h, &s, false, false, zether, &e, &o);
        assert!(out.stale.is_empty(), "{id}: {out:?}");
        assert_eq!(out.kept.len(), 1, "{id}");
        assert_eq!(
            (out.kept[0].position, &out.kept[0].entry),
            (head.position, &head.entry)
        );
    }
}

/// A history's `lines`: each line's leaf indices (its root, then each change).
fn positions(h: &Value) -> HashMap<String, Vec<u64>> {
    h["lines"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| {
            let p = v.as_array().unwrap().iter().map(|x| x.as_u64().unwrap());
            (k.clone(), p.collect())
        })
        .collect()
}

fn line_at(out: &RecoverOut, root: impl Into<Option<u64>>) -> &RecoveredLine {
    let root = root.into();
    out.lines
        .iter()
        .find(|l| l.root == root)
        .unwrap_or_else(|| panic!("no line at {root:?}: {out:?}"))
}

fn changes(l: &RecoveredLine) -> Vec<u64> {
    l.spends.iter().map(|s| s.change_index).collect()
}

fn kept_of(out: &RecoverOut, root: impl Into<Option<u64>>) -> Vec<String> {
    let root = root.into();
    out.kept
        .iter()
        .filter(|k| k.root == root)
        .map(|k| k.entry.clone())
        .collect()
}

/// R5-2, R6-1, R7-1 (`creator_lines`, the whole run over `full`): a's own lines above the bound (`unpassed`, `transfer`)
/// followed by their nullifiers, each change settled by the delivery input: own change where no record names it (a
/// record below and above, or the run ending at the count), the transfer's change the payee's by its memo, and the
/// payee's spend of that passed note found (chained); `transferUnder` (a known value) through its transfer. a's deposit
/// for b above the bound: outgoing by its creator memo (R3-3), passed (review cx-F-3, ZAP-0033): followed through b's
/// three spends on `ρ′ = hash2(RHO, ρ, 0)` (the depositor holds every note of its line), its head kept at b's live
/// change. b: its received note followed through three spends, the transferred notes received.
#[test]
fn creator_lines_whole_run() {
    let h = history("creator_lines");
    let s = set(&h, "full");
    let p = positions(&h);
    let a = wallet(A);
    let out = recover(a, &spend(a, &h), &h, &s, true, false, true, &[]);
    for name in ["unpassed", "transfer", "transferUnder"] {
        let ps = &p[name];
        let l = line_at(&out, ps[0]);
        assert_eq!(
            (l.outcome, changes(l), l.end),
            (
                LineRoot::Own,
                ps[1..].to_vec(),
                LineEnd::Live(*ps.last().unwrap())
            ),
            "{name}"
        );
        assert!(kept_of(&out, ps[0]).len() == 1, "{name}: its head");
    }
    let ps = &p["passed"];
    let l = line_at(&out, ps[0]);
    assert_eq!(
        (l.outcome, l.v, l.passed, changes(l), l.end),
        (
            LineRoot::Outgoing,
            PoolAmount::AboveBound,
            true,
            ps[1..].to_vec(),
            LineEnd::Live(*ps.last().unwrap())
        )
    );
    assert_eq!(
        kept_of(&out, l.root).len(),
        1,
        "the depositor's head at b's live change"
    );
    let b = wallet(B);
    let out = recover(b, &spend(b, &h), &h, &s, true, false, false, &[]);
    for (root, ch) in [
        (p["passed"][0], p["passed"][1..].to_vec()),
        (p["transfer"][2], vec![p["transfer"][3]]),
        (p["transferUnder"][2], vec![]),
    ] {
        let l = line_at(&out, root);
        assert!(matches!(l.outcome, LineRoot::Received { .. }), "{l:?}");
        assert_eq!(changes(l), ch, "{root}");
        assert_eq!(l.end, LineEnd::Live(*ch.last().unwrap_or(&root)));
    }
    #[cfg(feature = "vectors")]
    foreign_unpassed_successor(&h, &s, &p["passed"]);
}

/// ZAP-0033's `passed = 0` for another owner (allowed; only ZAP-0059's wallet rule sets 1, review cx-F-3): the `passed`
/// line's creator memo resealed under a's key as `(b, unpassed)`, as a depositor that marks it so writes it (above the
/// bound no rebuild reads the leaf). a's line: outgoing, its first spend b's: successor `not followed` (`ρ′_free` is
/// b's), no head, no fault.
#[cfg(feature = "vectors")]
fn foreign_unpassed_successor(h: &Value, s: &Set, ps: &[u64]) {
    use scaas_ua::wallet::{vectors_creator_memo_open, vectors_creator_memo_seal};
    let a = wallet(A);
    let sp = spend(a, h);
    let (c, t) = pool(h);
    let fvk = sp.vectors_chain().unwrap().fvk_seed;
    let leaf = s.leaves()[ps[0] as usize];
    let mut records = Pages::of(s).records;
    let code = &mut records.iter_mut().find(|r| r.0 == ps[0]).unwrap().1;
    let at = code.len()
        - vectors_creator_memo_seal(&fvk, &c, &t, &leaf, &[0; 32], false)
            .unwrap()
            .len();
    let (b, passed) = vectors_creator_memo_open(&fvk, &c, &t, &leaf, &code[at..]).unwrap();
    assert!(passed, "the wallet's memo: passed");
    code.truncate(at);
    code.extend(vectors_creator_memo_seal(&fvk, &c, &t, &leaf, &b, false).unwrap());
    let o = Opt {
        delivery: Some((Some(s.first), Some(s.count), records)),
        ..Opt::default()
    };
    let out = run_over(a, &sp, h, s, true, false, true, &[], &o);
    let l = line_at(&out, ps[0]);
    assert_eq!(
        (l.outcome, l.passed, changes(l), l.end),
        (LineRoot::Outgoing, false, vec![ps[1]], LineEnd::NotFollowed)
    );
    assert!(kept_of(&out, l.root).is_empty(), "no head past b's spend");
}

/// R5-2, R6-1 (the runs) and R5-3 (`creator_lines`): every line of more than one spend followed in runs of one spend
/// record each, on a's seed (the lines of unknown value, the transfer line through the payee's spend, the passed line
/// through b's spends: review cx-F-3) and b's (the received note): equal to the whole run (red while a head holds `ρ′` alone, or a run takes only the entry,
/// the record and the leaf word). a's box of the whole run handed to `shortened` (the tree ends at the unpassed line's
/// last change) and to `replaced` (that position holds another leaf): that head stale, the line equal to a run with no
/// box over the pages now given.
#[test]
fn creator_runs_one_record_each() {
    let h = history("creator_lines");
    let s = set(&h, "full");
    for (id, zether, n) in [(A, true, 4), (B, false, 1)] {
        let w = wallet(id);
        let sp = spend(w, &h);
        let whole = recover(w, &sp, &h, &s, true, false, zether, &[]);
        let lines: Vec<&RecoveredLine> =
            whole.lines.iter().filter(|l| l.spends.len() > 1).collect();
        assert_eq!(lines.len(), n, "{id}: {whole:?}");
        for l in lines {
            one_record_runs(w, &sp, &h, &s, true, zether, l, None);
        }
    }
    let a = wallet(A);
    let sp = spend(a, &h);
    let b = box_of(&recover(a, &sp, &h, &s, true, false, true, &[]));
    let p = positions(&h);
    let (root, last) = (p["unpassed"][0], p["unpassed"][3]);
    for name in ["shortened", "replaced"] {
        let s = set(&h, name);
        let boxed = recover(a, &sp, &h, &s, true, false, true, &b);
        let fresh = recover(a, &sp, &h, &s, true, false, true, &[]);
        assert_eq!(boxed.stale, vec![last], "{name}: {boxed:?}");
        assert_eq!(line_at(&boxed, root), line_at(&fresh, root), "{name}");
        assert_eq!(line_at(&fresh, root).end, LineEnd::Live(p["unpassed"][2]));
    }
}

/// R6-1, R7-3 (`creator_lines`, a's `transfer` line of unknown value and `transferUnder` under the bound): the first
/// spend's own change with the delivery input withheld: advanced where the leaf decides (a known value), waiting where
/// only the records can. The transfer (the second spend) from the head the first run returned, each input withheld by
/// itself: the first ordinal, the count, the records (the `withheld` set: they stop below the change short of the
/// count), the change's leaf word: waiting at the change, the head as it was, no entry written, no fault; the head's
/// own word: the head returned as it was; then the whole input: the transfer followed.
#[test]
fn withheld_inputs_wait() {
    let h = history("creator_lines");
    let s = set(&h, "full");
    let p = positions(&h);
    let a = wallet(A);
    let sp = spend(a, &h);
    let whole = recover(a, &sp, &h, &s, true, false, true, &[]);
    let all = s.records().spends;
    let only = |nf: Word| Some(all.iter().filter(|r| r.nf == nf).copied().collect());
    let records = Pages::of(&s).records;
    for (name, known) in [("transfer", false), ("transferUnder", true)] {
        let ps = &p[name];
        let l = line_at(&whole, ps[0]);
        let o = Opt {
            spends: only(l.spends[0].nf),
            delivery: Some((None, None, vec![])),
            ..Opt::default()
        };
        let x = run_over(a, &sp, &h, &s, true, false, true, &[], &o);
        let first = line_at(&x, ps[0]);
        if known {
            assert_eq!(first.spends, l.spends[..1], "{name}: the leaf decides");
        } else {
            assert_eq!(
                (first.end, first.spends.len()),
                (LineEnd::Waiting(ps[1]), 0),
                "{name}"
            );
        }
        let o = Opt {
            spends: only(l.spends[0].nf),
            ..Opt::default()
        };
        let x = run_over(a, &sp, &h, &s, true, false, true, &[], &o);
        let e = kept_of(&x, ps[0]);
        assert_eq!(e.len(), 1, "{name}: the head after the first spend");
        let second = || Opt {
            spends: only(l.spends[1].nf),
            ..Opt::default()
        };
        let withheld = set(&h, "withheld");
        let rows: [(&str, &Set, Opt); 4] = [
            (
                "first ordinal",
                &s,
                Opt {
                    delivery: Some((None, Some(s.count), records.clone())),
                    ..second()
                },
            ),
            (
                "count",
                &s,
                Opt {
                    delivery: Some((Some(s.first), None, records.clone())),
                    ..second()
                },
            ),
            ("records below the change", &withheld, second()),
            (
                "the change's word",
                &s,
                Opt {
                    upto: Some(ps[2]),
                    ..second()
                },
            ),
        ];
        for (what, ss, o) in rows {
            let x = run_over(a, &sp, &h, ss, true, false, true, &e, &o);
            let y = line_at(&x, ps[0]);
            assert_eq!(
                (y.end, y.spends.len()),
                (LineEnd::Waiting(ps[2]), 0),
                "{name}, {what}: {x:?}"
            );
            assert_eq!(kept_of(&x, ps[0]), e, "{name}, {what}: the head as it was");
            assert!(x.stale.is_empty(), "{name}, {what}");
        }
        let x = run_over(
            a,
            &sp,
            &h,
            &s,
            true,
            false,
            true,
            &e,
            &Opt {
                from: ps[1] + 1,
                ..second()
            },
        );
        assert_eq!(box_of(&x), e, "{name}: its word not given");
        assert!(x.stale.is_empty());
        let x = run_over(a, &sp, &h, &s, true, false, true, &e, &second());
        assert_eq!(
            line_at(&x, ps[0]).spends,
            l.spends[1..2],
            "{name}: the whole input"
        );
    }
}

/// R7-1 (canonical absence): a's own line above the bound, its change advanced as own change where the run is closed on
/// both sides: the pool whose delivery count is 0 (`no_deliveries`), a run from the list's first record whose first
/// leaf lies above the change (`delivery_above_change`; the record below and above, and the run ending at the count,
/// are `creator_lines_whole_run`'s). The control: that last run handed from ordinal 1 (no record, the count 1): not
/// closed below, waiting, not own change.
#[test]
fn canonical_absence_settles() {
    let a = wallet(A);
    for name in ["no_deliveries", "delivery_above_change"] {
        let h = history(name);
        let s = set(&h, "final");
        let ps = &positions(&h)["unpassed"];
        let out = recover(a, &spend(a, &h), &h, &s, true, false, true, &[]);
        let l = line_at(&out, ps[0]);
        assert_eq!(
            (l.outcome, changes(l), l.end),
            (LineRoot::Own, vec![ps[1]], LineEnd::Live(ps[1])),
            "{name}"
        );
        if name == "delivery_above_change" {
            let o = Opt {
                delivery: Some((Some(1), Some(1), vec![])),
                ..Opt::default()
            };
            let out = run_over(a, &spend(a, &h), &h, &s, true, false, true, &[], &o);
            let l = line_at(&out, ps[0]);
            assert_eq!(
                (l.end, l.spends.len()),
                (LineEnd::Waiting(ps[1]), 0),
                "control"
            );
            // the delivery input whole or refused: a run past the count, records out of leaf order
            let d = Pages::of(&s).records;
            let mut two = [d.clone(), d.clone()].concat();
            two[1].0 = 0;
            for (what, x) in [
                ("past the count", (Some(1), Some(1), d)),
                ("out of order", (Some(0), Some(2), two)),
            ] {
                let o = Opt {
                    delivery: Some(x),
                    ..Opt::default()
                };
                let r = try_run_over(a, &spend(a, &h), &h, &s, true, false, true, &[], &o);
                assert_eq!(r, Err(scaas_ua::wallet::Error::Argument), "{what}");
            }
        }
    }
}

/// R7-2, R8-1 (a memo that does not open): `memo_unopened`'s transfers, valid lengths and a creator memo sealed under
/// another key, on a's line of unknown value and under the bound: the spend by its record's public values, successor
/// `not followed`, no head for the line, no fault (red while a memo that does not open reads as own change). The same
/// on `creator_lines` with the leaf word at the transfer's change replaced (a record of a discarded checkpoint: the memo
/// key takes the leaf word); its control, the genuine word, is `creator_lines_whole_run`'s.
#[test]
fn memo_that_does_not_open() {
    let a = wallet(A);
    let h = history("memo_unopened");
    let p = positions(&h);
    let out = recover(
        a,
        &spend(a, &h),
        &h,
        &set(&h, "final"),
        true,
        false,
        true,
        &[],
    );
    for name in ["transfer", "transferUnder"] {
        let l = line_at(&out, p[name][0]);
        assert_eq!((l.spends.len(), l.end), (2, LineEnd::NotFollowed), "{name}");
        assert!(kept_of(&out, l.root).is_empty(), "{name}: no head");
    }
    let h = history("creator_lines");
    let s = set(&h, "full");
    let ps = &positions(&h)["transfer"];
    let o = Opt {
        edit: Some((ps[2], s.leaves()[0])),
        ..Opt::default()
    };
    let out = run_over(a, &spend(a, &h), &h, &s, true, false, true, &[], &o);
    let l = line_at(&out, ps[0]);
    assert_eq!((l.spends.len(), l.end), (2, LineEnd::NotFollowed));
    assert!(kept_of(&out, l.root).is_empty());
}

/// A full view handle of `h`'s UA (ZAP-0087: exported at tier 2, imported), Task 21's form.
fn full_of(w: &Wallet, h: &ZetherPoolSpend) -> ZetherPoolView<ViewFull> {
    let rec = KemRecordPair {
        version: 1,
        kem_pk_hash: w.payment_kem_key(h.ua(), 1, 1).unwrap().kem_pk_hash(),
    };
    let shown = h.view_key_export(2, None, &[], Some(&[1]), None).unwrap();
    let b = h
        .view_key_export(2, None, &[], Some(&[1]), Some(&shown.terms.check))
        .unwrap()
        .bytes
        .unwrap()
        .to_vec();
    let named = ViewKeyNamed {
        ua: h.ua(),
        chain_uid: h.chain_uid(),
        token: h.token(),
        tier: 2,
        scope: 0,
        version: None,
    };
    match zether_pool_view_import(&b, &named, &[rec]).unwrap().handle {
        ZetherPoolViewHandle::Full(f) => f,
        ZetherPoolViewHandle::Incoming(_) => panic!("a full handle"),
    }
}

/// The spend handle's line as a full handle sees it when the deposit is hidden (ZAP-0087): `v` and the live value
/// `unknown`, a `wMemo` amount `unverified`, a public withdraw by its record's amount; an outgoing deposit
/// `Undetermined` (the rebuild never ran).
fn withheld(l: &RecoveredLine) -> RecoveredLine {
    let mut x = l.clone();
    x.v = PoolAmount::Unknown;
    x.live_v = PoolAmount::Unknown;
    if x.outcome == LineRoot::Outgoing {
        x.outcome = LineRoot::Undetermined;
        x.end = LineEnd::Untraversed;
    }
    for s in &mut x.spends {
        if let (3, PoolAmount::Value(w)) = (s.kind, s.w) {
            s.w = PoolAmount::Unverified(w);
        }
    }
    x
}

/// ZAP-0087 (the full handle's trace, R3-3, D-5): over `lineage_bundle` / `lineage_compact` (`final`) and
/// `dummy_lineage` (`unspent`, `spent`), a's full handle answers as its spend handle except the values the spec
/// withholds: its hidden self-deposit `unknown` (own once its nullifier is in the spend pages, `Undetermined` while
/// not: the dummy history's `unspent`), the hidden deposit for b `Undetermined` (never outgoing), a `wMemo` amount on the
/// line `unverified`, a public withdraw by its record's amount; every other line equal. Its heads are heads of unknown
/// value where the spend handle's are not.
#[test]
fn full_handle_trace() {
    let a = wallet(A);
    for (name, set_name) in [
        ("lineage_bundle", "final"),
        ("lineage_compact", "final"),
        ("dummy_lineage", "unspent"),
        ("dummy_lineage", "spent"),
    ] {
        let h = history(name);
        let s = set(&h, set_name);
        let sp = spend(a, &h);
        let f = full_of(a, &sp);
        let by_spend = recover(a, &sp, &h, &s, false, false, true, &[]);
        let o = Opt {
            full: Some(&f),
            ..Opt::default()
        };
        let by_full = run_over(a, &sp, &h, &s, false, false, false, &[], &o);
        assert_eq!(
            by_spend.lines.len(),
            by_full.lines.len(),
            "{name} {set_name}"
        );
        let mut hidden = Vec::new();
        for x in &by_spend.lines {
            let y = line_at(&by_full, x.root);
            if y.v == PoolAmount::Unknown && x.v != PoolAmount::Unknown {
                let mut want = withheld(x);
                if set_name == "unspent" {
                    want.outcome = LineRoot::Undetermined;
                    want.end = LineEnd::Untraversed;
                }
                // undetermined: the nullifier under the handle's own `nk`, which the spend handle does not return where it
                // tells the line outgoing (not followed)
                if want.outcome == LineRoot::Undetermined {
                    assert!(y.nullifier.is_some(), "{name} {set_name}");
                    want.nullifier = y.nullifier;
                }
                assert_eq!(*y, want, "{name} {set_name}");
                hidden.push(y.outcome);
            } else {
                assert_eq!(y, x, "{name} {set_name}");
            }
        }
        // the own hidden self-deposit (own once spent) and, on the lineage histories, the hidden deposit for b
        let own = if set_name == "unspent" {
            LineRoot::Undetermined
        } else {
            LineRoot::Own
        };
        assert!(hidden.contains(&own), "{name} {set_name}: {hidden:?}");
        if name != "dummy_lineage" {
            assert!(
                hidden.contains(&LineRoot::Undetermined),
                "{name}: {hidden:?}"
            );
        }
    }
}

/// The received hidden credits (ZAP-0053 (3); Codex U-13, D-10): on `lineage_bundle` / `lineage_compact` (both
/// received before a's roll-over) a's spend handle with the Zether key reads both from their slots, 250 (its own line's
/// hidden-amount withdraw) and 150 (from b's unrelated note); without the key, and on the full handle, the first is its
/// line's `wMemo` amount (`unverified`: the line's value is withheld) and the second `unknown`. On `bound_bundle` b's
/// credits of 2^20 and 2^20 + 1: the first recovered, the second `above bound`, its record kept in the output.
#[test]
fn received_credits_from_the_slots() {
    let a = wallet(A);
    let by_nf = |out: &RecoverOut, nf: &Word| out.credits.iter().find(|c| c.nf == *nf).unwrap().w;
    for name in ["lineage_bundle", "lineage_compact"] {
        let h = history(name);
        let s = set(&h, "final");
        let sp = spend(a, &h);
        let keyed = recover(a, &sp, &h, &s, false, false, true, &[]);
        let own_nf = keyed
            .lines
            .iter()
            .flat_map(|l| &l.spends)
            .find(|x| x.kind == 3)
            .unwrap()
            .nf;
        let other_nf = keyed.credits.iter().find(|c| c.nf != own_nf).unwrap().nf;
        assert_eq!(keyed.credits.len(), 2, "{name}: {:?}", keyed.credits);
        assert_eq!(by_nf(&keyed, &own_nf), PoolAmount::Value(250), "{name}");
        assert_eq!(by_nf(&keyed, &other_nf), PoolAmount::Value(150), "{name}");
        let f = full_of(a, &sp);
        let o = Opt {
            full: Some(&f),
            ..Opt::default()
        };
        for out in [
            recover(a, &sp, &h, &s, false, false, false, &[]),
            run_over(a, &sp, &h, &s, false, false, false, &[], &o),
        ] {
            assert_eq!(by_nf(&out, &own_nf), PoolAmount::Unverified(250), "{name}");
            assert_eq!(by_nf(&out, &other_nf), PoolAmount::Unknown, "{name}");
        }
    }
    let b = wallet(B);
    let h = history("bound_bundle");
    let s = set(&h, "final");
    let out = recover(b, &spend(b, &h), &h, &s, false, false, true, &[]);
    let mut w: Vec<PoolAmount> = out.credits.iter().map(|c| c.w).collect();
    w.sort_by_key(|x| format!("{x:?}"));
    assert_eq!(w, vec![PoolAmount::AboveBound, PoolAmount::Value(1 << 20)]);
}

/// ARCH-POS-0013 for the credits: `R_w` comes from the slots of `poolCredits[nf]` only. Credit bytes as a raw field, the
/// words of another nullifier's slots, and the credit of an nf no kind-3 spend record names are each refused alike
/// (`Argument`, nothing returned, the key unused under `vectors`); the control, the genuine words, reads 150.
#[test]
fn credit_bytes_not_from_the_slots_tell_nothing() {
    let a = wallet(A);
    let h = history("lineage_bundle");
    let s = set(&h, "final");
    let sp = spend(a, &h);
    let r = s.records();
    let key = a.zether_key(60, 0, 7).unwrap();
    let y = key.y();
    let all = s.credits(&h, &sp.ua(), &y, &r.spends);
    let run = |c: Value, spends: &[PoolSpendRecord]| {
        Pages::of(&s).with(|pp| {
            sp.pool_recover(
                &RecoverInput {
                    creator: false,
                    group: false,
                    pages: *pp,
                    words: &[],
                    delivery_first: None,
                    delivery_count: None,
                    deposits: &r.deposits,
                    spends,
                    public_nonce_first: 0,
                    public_nonces: 0,
                    transfers: &[],
                    credits: &[c],
                    zether_y: None,
                    versions: &[],
                    entries: &[],
                },
                Some(&key),
            )
        })
    };
    let genuine = all
        .iter()
        .find(|c| run((*c).clone(), &r.spends).unwrap().credits[0].w == PoolAmount::Value(150))
        .expect("control: the credit of 150 from its slots")
        .clone();
    let rw = |c: &Value| {
        let s = c["creditWords"].as_array().unwrap();
        s[2..]
            .iter()
            .flat_map(|x| hx(&x["word"]))
            .collect::<Vec<u8>>()
    };
    let other = all.iter().find(|c| c["nf"] != genuine["nf"]).unwrap();
    let mut raw = genuine.clone();
    raw["record"] = json!(format!("0x{}", hex::encode(rw(other))));
    let mut moved = genuine.clone();
    moved["creditWords"] = other["creditWords"].clone();
    let nf = w32(&genuine["nf"]);
    let without: Vec<PoolSpendRecord> = r.spends.iter().filter(|x| x.nf != nf).copied().collect();
    #[cfg(feature = "vectors")]
    let uses = scaas_ua::facade::zether::vectors_key_uses();
    for (what, c, spends) in [
        ("raw credit bytes", raw, &r.spends[..]),
        ("another nf's slots", moved, &r.spends[..]),
        (
            "no kind-3 record names its nf",
            genuine.clone(),
            &without[..],
        ),
    ] {
        assert_eq!(
            run(c, spends),
            Err(scaas_ua::wallet::Error::Argument),
            "{what}"
        );
    }
    #[cfg(feature = "vectors")]
    assert_eq!(
        scaas_ua::facade::zether::vectors_key_uses(),
        uses,
        "the key unused"
    );
}

/// ZAP-0053 (2), ZAP-0021 (Codex full read A-2): on `zero_line` a's hidden self-deposit withdrawn whole, then its
/// change of 0 spent by a zero-value withdraw (`zeroSpent`): both spends in the line, the second change the live note of
/// value 0 (red while a line stops at a zero change: one spend, the live value 0 at the first change).
#[test]
fn line_goes_through_a_zero_change() {
    let a = wallet(A);
    let h = history("zero_line");
    let s = set(&h, "zeroSpent");
    let out = recover(a, &spend(a, &h), &h, &s, false, false, true, &[]);
    let l = out
        .lines
        .iter()
        .find(|l| l.outcome == LineRoot::Own)
        .unwrap();
    assert_eq!(
        ws(l),
        vec![(1, PoolAmount::Value(V)), (1, PoolAmount::Value(0))]
    );
    assert_eq!(
        (l.live_v, l.end),
        (
            PoolAmount::Value(0),
            LineEnd::Live(l.spends[1].change_index)
        )
    );
}

/// The zero change unspent (`zeroLive`) is the line's live note, of value 0, with its head kept.
#[test]
fn unspent_zero_change_is_the_live_note() {
    let a = wallet(A);
    let h = history("zero_line");
    let s = set(&h, "zeroLive");
    let out = recover(a, &spend(a, &h), &h, &s, false, false, true, &[]);
    let l = out
        .lines
        .iter()
        .find(|l| l.outcome == LineRoot::Own)
        .unwrap();
    assert_eq!(ws(l), vec![(1, PoolAmount::Value(V))]);
    let at = l.spends[0].change_index;
    assert_eq!((l.live_v, l.end), (PoolAmount::Value(0), LineEnd::Live(at)));
    assert!(out
        .kept
        .iter()
        .any(|k| k.root == l.root && k.position == at && k.mark == POOL_MARK_HEAD));
}

/// A public deposit's nonce (its label's, by the record), salt and value.
#[cfg(feature = "vectors")]
fn public_opening(h: &Value, dep: &Word, d: &PoolDepositRecord) -> (u64, [u8; 16], u64) {
    let (c, t) = pool(h);
    let n = (0..2048)
        .find(|n| {
            zether_prover::pool::label(&c, &t, dep, zether_prover::pool::DepositSource::Public, *n)
                == d.label
        })
        .expect("the deposit's nonce");
    (
        n,
        d.reference[8..24].try_into().unwrap(),
        u64::from_be_bytes(d.reference[..8].try_into().unwrap()),
    )
}

/// The outgoing entry (R3-1) the depositor's handle `by` keeps for its public deposit `d` paid to `owner` at `k`; `passed`
/// the deposit's (ZAP-0059's wallet rule, review cx-F-3: set on a `CREATOR` deposit for another owner), so the entry's
/// leaf is the deposit's.
#[cfg(feature = "vectors")]
fn outgoing_entry(
    h: &Value,
    by: &ZetherPoolSpend,
    d: &PoolDepositRecord,
    owner: &Word,
    k: u32,
    passed: bool,
) -> String {
    let (n, salt, v) = public_opening(h, &by.ua(), d);
    let rho = by.vectors_rho(2, n, &salt, owner).unwrap();
    by.vectors_keep(
        scaas_ua::wallet::POOL_MARK_OUTGOING,
        scaas_ua::wallet::POOL_POSITION_UNKNOWN,
        v,
        &d.label,
        &rho,
        passed,
        k,
        owner,
    )
    .unwrap()
    .0
}

/// Codex U-5, L3L4 A-2, R3-1 (the group rows): on `group_uas` (`LINEAGE`) member B's restore of the msig M with B's box
/// (the outgoing entries of its two payments: on A's request of M, and to a's Zether UA) shows both `Outgoing`, its own
/// self-deposit own and A's self-deposit `Unattributed` (never outgoing); without the box both payments are
/// `Unattributed`. The group-key UA G's self-deposit, built by a, is `Unattributed` in b's restore. On `creator_groups`
/// (`CREATOR`) B's box (its entries passed, as the deposits: review cx-F-3) attributes both payments, and so does B's
/// creator memo with no box; A's self-deposit stays `Unattributed` there too.
#[cfg(feature = "vectors")]
#[test]
fn group_outgoing_by_box_and_by_creator_memo() {
    let (a, b) = (wallet(A), wallet(B));
    let sorted = |mut v: Vec<LineRoot>| {
        v.sort_by_key(|x| format!("{x:?}"));
        v
    };
    let (own, out, u) = (LineRoot::Own, LineRoot::Outgoing, LineRoot::Unattributed);
    let rec = LineRoot::Received { kem_version: 1 };
    for (name, creator) in [("group_uas", false), ("creator_groups", true)] {
        let h = history(name);
        let s = set(&h, "final");
        let (c, t) = pool(&h);
        let m = w32(&h["msig"]);
        let (am, bm) = (
            a.zether_pool_spend(m, c, t).unwrap(),
            b.zether_pool_spend(m, c, t).unwrap(),
        );
        let r = s.records();
        let payments = [
            (&r.deposits[0], am.address(1, 1).unwrap()),
            (&r.deposits[3], spend(a, &h).address(1, 1).unwrap()),
        ];
        let boxed: Vec<String> = payments
            .iter()
            .map(|(d, owner)| outgoing_entry(&h, &bm, d, owner, 1, creator))
            .collect();
        let with = recover(b, &bm, &h, &s, creator, true, false, &boxed);
        assert_eq!(
            outcomes(&with),
            sorted(vec![own, out, out, u]),
            "{name}: B with its box"
        );
        let alone = recover(b, &bm, &h, &s, creator, true, false, &[]);
        let want = if creator {
            vec![own, out, out, u]
        } else {
            vec![own, u, u, u]
        };
        assert_eq!(
            outcomes(&alone),
            sorted(want),
            "{name}: B from its seed alone"
        );
        let by_a = recover(a, &am, &h, &s, creator, true, false, &[]);
        assert_eq!(
            outcomes(&by_a),
            sorted(vec![own, rec, u, u]),
            "{name}: member A"
        );
        let g = b.zether_pool_spend(w32(&h["group"]), c, t).unwrap();
        let by_b = recover(b, &g, &h, &s, creator, true, false, &[]);
        assert_eq!(
            outcomes(&by_b),
            vec![u],
            "{name}: G's deposit from b's seed"
        );
    }
}

/// R3-1 on a single-seed UA: a's hidden deposit for b on `lineage_bundle` restored `Outgoing` with its outgoing entry in
/// the box exactly as without it (the entry returned as handed), and a's handle derived again from the seed (a wallet
/// opened anew from the mnemonic) gives the same restore.
#[cfg(feature = "vectors")]
#[test]
fn single_seed_outgoing_entry_restores_the_same() {
    let a = wallet(A);
    let h = history("lineage_bundle");
    let s = set(&h, "final");
    let sp = spend(a, &h);
    let r = s.records();
    let (c, t) = pool(&h);
    let without = recover(a, &sp, &h, &s, false, false, true, &[]);
    let o = without
        .lines
        .iter()
        .find(|l| l.outcome == LineRoot::Outgoing)
        .unwrap();
    let d = r
        .deposits
        .iter()
        .find(|d| Some(d.label) == o.label)
        .unwrap();
    let n = (0..64)
        .find(|n| {
            zether_prover::pool::label(
                &c,
                &t,
                &sp.ua(),
                zether_prover::pool::DepositSource::Hidden,
                *n,
            ) == d.label
        })
        .unwrap();
    let salt: [u8; 16] = s.bytes_at(&at(&d.reference, &field_of("zether", 9)))[..16]
        .try_into()
        .unwrap();
    let owner = spend(wallet(B), &h).address(1, 1).unwrap();
    let rho = sp.vectors_rho(1, n, &salt, &owner).unwrap();
    let e = sp
        .vectors_keep(
            scaas_ua::wallet::POOL_MARK_OUTGOING,
            scaas_ua::wallet::POOL_POSITION_UNKNOWN,
            V,
            &d.label,
            &rho,
            false,
            1,
            &owner,
        )
        .unwrap();
    let with = recover(
        a,
        &sp,
        &h,
        &s,
        false,
        false,
        true,
        std::slice::from_ref(&e.0),
    );
    assert_eq!(with.lines, without.lines, "the same restore with the entry");
    assert!(
        with.kept.iter().any(|k| k.entry == e.0),
        "returned as handed"
    );
    // `wallet` opens a new wallet from the mnemonic on each call: the handle derived again
    let again = wallet(A);
    let sp2 = spend(again, &h);
    let re = recover(
        again,
        &sp2,
        &h,
        &s,
        false,
        false,
        true,
        std::slice::from_ref(&e.0),
    );
    assert_eq!(
        re.lines, with.lines,
        "the handle derived again from the seed"
    );
}

/// `many_imports`' notes as b's imported entries (controller call 22w): each opening rebuilt from its deposit record by
/// the depositor's handle (a's native id; the payer's resend, Task 21) and sealed by b's handle as `imported` at its leaf.
#[cfg(feature = "vectors")]
fn imported_entries(h: &Value, s: &Set, bh: &ZetherPoolSpend) -> Vec<String> {
    let a = wallet(A);
    let nat = a.native_key(Network::Evm, 0, None).unwrap();
    let mut id = [0u8; 32];
    id[12..]
        .copy_from_slice(&hex::decode(nat.address().unwrap().trim_start_matches("0x")).unwrap());
    let (c, t) = pool(h);
    let payer = a.zether_pool_spend(id, c, t).unwrap();
    let owner = bh.address(1, 1).unwrap();
    s.records()
        .deposits
        .iter()
        .enumerate()
        .map(|(i, d)| {
            let n = i as u64;
            assert_eq!(
                zether_prover::pool::label(
                    &c,
                    &t,
                    &id,
                    zether_prover::pool::DepositSource::Public,
                    n
                ),
                d.label,
                "nonce {n}"
            );
            let salt: [u8; 16] = d.reference[8..24].try_into().unwrap();
            let rho = payer.vectors_rho(2, n, &salt, &owner).unwrap();
            let (e, leaf) = bh
                .vectors_keep(
                    scaas_ua::wallet::POOL_MARK_IMPORTED,
                    d.leaf_index,
                    V,
                    &d.label,
                    &rho,
                    false,
                    1,
                    &owner,
                )
                .unwrap();
            assert_eq!(
                leaf,
                s.leaves()[d.leaf_index as usize],
                "the leaf at {}",
                d.leaf_index
            );
            e
        })
        .collect()
}

fn by_root(out: &RecoverOut) -> Vec<RecoveredLine> {
    let mut l = out.lines.clone();
    l.sort_by_key(|x| x.root);
    l
}

/// R4-3, controller call 12 (`many_imports`: 1,025 notes of b, the last spent in part): b's imported openings, more than
/// one command takes (`POOL_KEPT_MAX` 1,024: the whole box in one command is `Argument`), handed in two commands over the
/// same pages with the delivery records withheld (the box's openings the only roots): the second returns the partly
/// spent root's change as a head, every entry returned and none stale; together the two runs equal the whole run that
/// finds the same notes by their delivery records; the box returned, handed back, goes on from the head.
#[cfg(feature = "vectors")]
#[test]
fn imported_roots_beyond_one_command() {
    let b = wallet(B);
    let h = history("many_imports");
    let s = set(&h, "final");
    let bh = spend(b, &h);
    let entries = imported_entries(&h, &s, &bh);
    assert_eq!(entries.len(), 1025);
    let max = scaas_ua::wallet::POOL_KEPT_MAX;
    let no_records = Opt {
        delivery: Some((None, None, Vec::new())),
        ..Opt::default()
    };
    let run = |e: &[String]| try_run_over(b, &bh, &h, &s, false, false, false, e, &no_records);
    assert_eq!(
        run(&entries),
        Err(scaas_ua::wallet::Error::Argument),
        "one command, 1,025 entries"
    );
    let (one, two) = (run(&entries[..max]).unwrap(), run(&entries[max..]).unwrap());
    let whole = recover(b, &bh, &h, &s, false, false, false, &[]);
    assert_eq!(whole.lines.len(), 1025, "{:?}", whole.lines.len());
    let mut both = one.clone();
    both.lines.extend(two.lines.iter().cloned());
    assert_eq!(
        by_root(&both),
        by_root(&whole),
        "two commands together equal the whole run"
    );
    assert!(
        one.stale.is_empty() && two.stale.is_empty(),
        "no entry removed"
    );
    assert_eq!(one.kept.len(), max, "every entry returned");
    let spent = two
        .lines
        .iter()
        .find(|l| !l.spends.is_empty())
        .expect("the partly spent root");
    assert_eq!(ws(spent), vec![(1, PoolAmount::Value(100))]);
    let head = two
        .kept
        .iter()
        .find(|k| k.root == spent.root && k.mark == POOL_MARK_HEAD)
        .expect("its change's head");
    assert_eq!(LineEnd::Live(head.position), spent.end);
    assert!(
        two.kept.iter().any(|k| k.entry == entries[max]),
        "the imported root kept beside its head"
    );
    // the box handed back: the line goes on from its head (no earlier spend replayed), the root used and kept again
    let again = run(&box_of(&two)).unwrap();
    let l = again.lines.iter().find(|l| l.root == spent.root).unwrap();
    assert_eq!(
        (l.end, l.live_v),
        (spent.end, spent.live_v),
        "from the head"
    );
    assert!(again.kept.iter().any(|k| k.entry == entries[max]));
    assert!(again.kept.iter().any(|k| k.entry == head.entry));
}

/// Task 24's page bound, no state between calls: b's recovery of `many_imports` (eleven pages of leaves) in runs of one
/// page each, every run given its page, the delivery records of that page with their first ordinal and the count, and
/// the box the run before returned: together equal to one whole run.
#[test]
fn runs_of_one_page_equal_the_whole_run() {
    let b = wallet(B);
    let h = history("many_imports");
    let s = set(&h, "final");
    let bh = spend(b, &h);
    let whole = recover(b, &bh, &h, &s, false, false, false, &[]);
    let page = 100u64;
    let all = s.deliveries();
    let (mut got, mut bx) = (Vec::new(), Vec::new());
    for from in (0..s.next).step_by(page as usize) {
        let upto = (from + page).min(s.next);
        let first = all
            .iter()
            .position(|(i, _)| *i >= from)
            .unwrap_or(all.len());
        let recs: Vec<(u64, Vec<u8>)> = all
            .iter()
            .filter(|(i, _)| *i >= from && *i < upto)
            .cloned()
            .collect();
        let o = Opt {
            from,
            upto: Some(upto),
            delivery: Some((Some(first as u64), Some(s.count), recs)),
            ..Opt::default()
        };
        let out = run_over(b, &bh, &h, &s, false, false, false, &bx, &o);
        bx = box_of(&out);
        got.extend(out.lines);
    }
    assert!(s.next > 10 * page, "eleven pages");
    let got = RecoverOut {
        lines: got,
        ..RecoverOut::default()
    };
    assert_eq!(by_root(&got), by_root(&whole));
}

/// ZAP-0078's Change of 2026-12-27 over review A-1 (ZAP-0053 (2); AGENTS "bound every untrusted decode"): a spend record whose
/// `changeIndex` is not above the spent note's index (a node's lie: the contract appends the change after the spent leaf)
/// leaves its line waiting, under no name of its own, and the run ends with every other line as it was: an `Argument` here
/// told a node, by the scan that kept nothing, whose spend it is. On a line of unknown value, followed by its nullifiers alone,
/// nothing else stops it (before A-1 the run never returned: it is watched from another thread), and on a line of known value
/// too. The honest records of both histories run (the control).
#[test]
fn change_index_not_above_the_spent_one_waits() {
    for (name, unknown) in [("bound_bundle", true), ("lineage_bundle", false)] {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let a = wallet(A);
            let h = history(name);
            let s = set(&h, "final");
            let sp = spend(a, &h);
            let honest = recover(a, &sp, &h, &s, false, false, true, &[]);
            let l = honest
                .lines
                .iter()
                .find(|l| {
                    !l.spends.is_empty()
                        && (l.v == PoolAmount::AboveBound) == unknown
                        && (unknown || matches!(l.v, PoolAmount::Value(_)))
                })
                .expect("a spent line")
                .clone();
            let at = l.root.unwrap();
            let mut spends = s.records().spends;
            let x = spends
                .iter_mut()
                .find(|x| x.nf == l.spends[0].nf)
                .expect("its first spend's record");
            x.record[27..31].copy_from_slice(&u32::try_from(at).unwrap().to_be_bytes());
            let o = Opt {
                spends: Some(spends),
                ..Opt::default()
            };
            let got = try_run_over(a, &sp, &h, &s, false, false, true, &[], &o);
            let _ = tx.send((at, l.spends[0].nf, honest, got));
        });
        let r = rx.recv_timeout(std::time::Duration::from_secs(300));
        let (at, nf, honest, got) = r.expect("the run ends");
        let got = got.unwrap_or_else(|e| panic!("{name}: the run refused: {e:?}"));
        let l = line_at(&got, at);
        assert_eq!((l.end, l.spends.len()), (LineEnd::Waiting(at), 0), "{name}");
        assert_eq!(l.nullifier, Some(nf), "{name}: compared again from there");
        assert_eq!(kept_of(&got, at).len(), 1, "{name}: its opening kept");
        let others = |o: &RecoverOut| {
            let all = o.lines.iter().filter(|l| l.root != Some(at));
            all.cloned().collect::<Vec<_>>()
        };
        assert_eq!(others(&got), others(&honest), "{name}: the other lines");
    }
}

/// ZAP-0078's Change of 2026-12-27: a root entry of the box whose payment KEM version the caller's list leaves out (a node's
/// registry answer) refuses no run: its line is followed, how it was found not said. The control: the version listed.
#[test]
fn root_entry_of_an_unlisted_version_refuses_no_run() {
    let (b, h) = (wallet(B), history("import_lines"));
    let (s, sp) = (set(&h, "unspent"), spend(b, &h));
    let box_ = box_of(&recover(b, &sp, &h, &s, false, false, false, &[]));
    assert_eq!(box_.len(), 2, "the received notes' reopenable openings");
    let outcomes_of = |versions: Vec<u64>| {
        let o = Opt {
            versions: Some(versions),
            delivery: Some((Some(0), Some(0), vec![])),
            ..Opt::default()
        };
        let out = try_run_over(b, &sp, &h, &s, false, false, false, &box_, &o);
        let out = out.unwrap_or_else(|e| panic!("the run refused: {e:?}"));
        assert!(out.lines.iter().all(|l| matches!(l.end, LineEnd::Live(_))));
        outcomes(&out)
    };
    assert_eq!(
        outcomes_of(vec![1]),
        vec![LineRoot::Received { kem_version: 1 }; box_.len()]
    );
    assert_eq!(outcomes_of(vec![2]), vec![LineRoot::Continued; box_.len()]);
}

/// Review A-2 (ZAP-0076: counts before elements; plan call 12): the public nonce window is bounded like every other list
/// (`POOL_RUN_RECORDS` nonces at most; past it, and a window past `u64`, `Argument` before any label) and read from its
/// first nonce: the native id's one public deposit (nonce 0) is found by a window over it and not by one past it.
#[test]
fn public_nonce_window_bounded_and_read_from_its_first() {
    let a = wallet(A);
    let h = history("lineage_bundle");
    let s = set(&h, "final");
    let nat = a.native_key(Network::Evm, 0, None).unwrap();
    let mut id = [0u8; 32];
    id[12..]
        .copy_from_slice(&hex::decode(nat.address().unwrap().trim_start_matches("0x")).unwrap());
    let (c, t) = pool(&h);
    let sp = a.zether_pool_spend(id, c, t).unwrap();
    let max = scaas_ua::facade::zether_pool::cmd::POOL_RUN_RECORDS as u64;
    let run = |first: u64, n: u64| {
        let o = Opt {
            nonce_first: first,
            nonces: Some(n),
            ..Opt::default()
        };
        try_run_over(a, &sp, &h, &s, false, false, false, &[], &o).map(|o| o.lines.len())
    };
    assert_eq!(run(0, max), Ok(1), "the bound itself");
    assert_eq!(
        run(0, max + 1),
        Err(scaas_ua::wallet::Error::Argument),
        "past the bound"
    );
    assert_eq!(
        run(u64::MAX, 1),
        Err(scaas_ua::wallet::Error::Argument),
        "past u64"
    );
    assert_eq!(run(0, 1), Ok(1), "a window over nonce 0");
    assert_eq!(run(1, 1), Ok(0), "a window past it");
}

/// Review A-7 (plan call 12; ZAP-0076: counts before elements): `recover` repeats `scan`'s bounds behind the door,
/// each `Argument` before any key: more versions than a view key lists, more delivery records than a run holds, a
/// record's code over its bound, more deposit or spend records than a run holds. Each case one bound past; the empty
/// run the control.
#[test]
fn recover_repeats_the_scan_bounds() {
    use scaas_ua::facade::zether_pool::tree::{PAGE_MAX, RUN_MAX_PAGES};
    let h = history("lineage_bundle");
    let sp = spend(wallet(A), &h);
    let run_max = RUN_MAX_PAGES * PAGE_MAX;
    let code_max = 2 + 1600 + 93 + 49;
    let dep = PoolDepositRecord {
        label: [0; 32],
        depositor: [0; 32],
        reference: [0; 32],
        leaf_index: 0,
        source: 0,
    };
    // a ragequit's record: it names no change (one at or above the leaf count is refused, ZAP-0074 (3))
    let mut record = [0; 32];
    record[31] = 2;
    let spr = PoolSpendRecord {
        nf: [0; 32],
        record,
        w_memo: [0; 32],
        second: None,
    };
    let (short, long) = (vec![0u8; code_max], vec![0u8; code_max + 1]);
    let run = |versions: usize, deliveries: usize, code: &[u8], deposits: usize, spends: usize| {
        let d: Vec<DeliveryRecord> = (0..deliveries)
            .map(|i| DeliveryRecord {
                leaf_index: i as u64,
                code,
            })
            .collect();
        sp.pool_recover(
            &RecoverInput {
                creator: false,
                group: false,
                pages: PoolPages {
                    start: 0,
                    leaves: &[],
                    next_index: 0,
                    deliveries: &d,
                },
                words: &[],
                delivery_first: None,
                delivery_count: None,
                deposits: &vec![dep; deposits],
                spends: &vec![spr; spends],
                public_nonce_first: 0,
                public_nonces: 0,
                transfers: &[],
                credits: &[],
                zether_y: None,
                versions: &vec![1; versions],
                entries: &[],
            },
            None,
        )
        .map(|_| ())
        .err()
    };
    let max = scaas_ua::wallet::POOL_KNOWN_VERSIONS_MAX;
    assert_eq!(
        run(max, run_max, &short, run_max, run_max),
        None,
        "control: every bound itself"
    );
    for (why, got) in [
        ("versions", run(max + 1, 0, &short, 0, 0)),
        ("delivery records", run(0, run_max + 1, &short, 0, 0)),
        ("a record's code", run(0, 1, &long, 0, 0)),
        ("deposit records", run(0, 0, &short, run_max + 1, 0)),
        ("spend records", run(0, 0, &short, 0, run_max + 1)),
    ] {
        assert_eq!(
            got,
            Some(scaas_ua::wallet::Error::Argument),
            "A-7: {why} past the bound"
        );
    }
}

/// Review D-4 (RFP-0004 item 1 in spirit): `state.json`'s 19 histories and each one's page sets, by name, in order: a
/// history added or dropped by the writer is noticed here.
#[test]
fn state_histories_and_page_sets() {
    let got: Vec<(String, Vec<String>)> = read("vectors/zether-pool/state.json")["histories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| {
            let sets = h["pageSets"].as_array().unwrap();
            let names = sets.iter().map(|s| s["name"].as_str().unwrap().to_string());
            (h["name"].as_str().unwrap().to_string(), names.collect())
        })
        .collect();
    let want = [
        ("lineage_bundle", &["final"][..]),
        ("creator_bundle", &["final"][..]),
        ("lineage_compact", &["final"][..]),
        ("creator_compact", &["final"][..]),
        ("bound_bundle", &["final"][..]),
        ("dummy_lineage", &["unspent", "spent"][..]),
        ("replaced_leaf", &["first", "second"][..]),
        ("group_uas", &["final"][..]),
        (
            "import_lines",
            &["unspent", "full", "lastAbsent", "importedAbsent"][..],
        ),
        (
            "creator_lines",
            &["run1", "run2", "full", "withheld", "shortened", "replaced"][..],
        ),
        ("memo_unopened", &["final"][..]),
        ("no_deliveries", &["final"][..]),
        ("delivery_above_change", &["final"][..]),
        ("zero_line", &["zeroLive", "zeroSpent"][..]),
        ("creator_groups", &["final"][..]),
        ("many_imports", &["final"][..]),
        ("link_lineage", &["final"][..]),
        // L4 T27: the two whose deposits carry proved copies for the auditors
        ("auditors_bundle", &["final"][..]),
        ("auditors_compact", &["final"][..]),
    ];
    let want: Vec<(String, Vec<String>)> = want
        .iter()
        .map(|(h, s)| (h.to_string(), s.iter().map(|n| n.to_string()).collect()))
        .collect();
    assert_eq!(got.len(), 19);
    assert_eq!(got, want);
}

/// Review D-4 (plan Task 20 "on a BUNDLE and on a COMPACT token"): the `CREATOR` histories through `poolRecover` on
/// both layouts. b's received line (a's public deposit for b, version 1, `k` 1, passed: a `CREATOR` deposit for another
/// owner, ZAP-0059, review cx-F-3): b's partial withdraw of 400 with its change at the next position, then the change's
/// ragequit (600) by the label's depositor; the line ends `Ragequit`.
#[test]
fn creator_lines_on_bundle_and_compact() {
    let b = wallet(B);
    for name in ["creator_bundle", "creator_compact"] {
        let h = history(name);
        let s = set(&h, "final");
        let out = recover(b, &spend(b, &h), &h, &s, true, false, false, &[]);
        assert_eq!(out.lines.len(), 1, "{name}: {out:?}");
        let l = &out.lines[0];
        assert_eq!(
            (l.outcome, l.v, l.passed, l.k),
            (
                LineRoot::Received { kem_version: 1 },
                PoolAmount::Value(V),
                true,
                1
            ),
            "{name}"
        );
        assert_eq!(
            ws(l),
            vec![(1, PoolAmount::Value(400)), (2, PoolAmount::Value(V - 400))],
            "{name}"
        );
        assert_eq!(
            (l.spends[0].change_index, l.end),
            (l.root.unwrap() + 1, LineEnd::Ragequit),
            "{name}"
        );
    }
}

/// The words a continuation names from `s`: at `entries`' positions and at the change of each of `spends`.
fn named(s: &Set, kept: &[KeptEntry], spends: &[PoolSpendRecord]) -> Vec<(u64, Word)> {
    let l = s.leaves();
    let mut at: Vec<u64> = kept.iter().map(|k| k.position).collect();
    let ci = |r: &Word| u64::from(u32::from_be_bytes(r[27..31].try_into().unwrap()));
    at.extend(
        spends
            .iter()
            .filter(|x| x.record[31] != 2)
            .map(|x| ci(&x.record)),
    );
    at.sort_unstable();
    at.dedup();
    at.into_iter()
        .filter(|i| *i < s.next)
        .map(|i| (i, l[i as usize]))
        .collect()
}

/// A continuation over `s`: no page and no root input, the kept entries, `spends` and the words they need.
fn alone(s: &Set, kept: &[KeptEntry], spends: Vec<PoolSpendRecord>) -> Opt<'static> {
    Opt {
        words: named(s, kept, &spends),
        spends: Some(spends),
        from: s.next,
        rootless: true,
        ..Opt::default()
    }
}

/// Every history of `state.json` and page set of it, on a's and on b's seed, for the UA of the wallet's Zether key
/// (ZAP-0053's recovery list; `many_imports` is more than one command and `imported_roots_beyond_one_command`'s).
fn cases() -> Vec<(&'static str, String, String, bool)> {
    let v = read("vectors/zether-pool/state.json");
    let mut out = Vec::new();
    for h in v["histories"].as_array().unwrap() {
        let name = h["name"].as_str().unwrap();
        if name == "many_imports" {
            continue;
        }
        for s in h["pageSets"].as_array().unwrap() {
            for id in [A, B] {
                let set_name = s["name"].as_str().unwrap().to_string();
                out.push((id, name.to_string(), set_name, h["creator"] == true));
            }
        }
    }
    out
}

/// The caller's merge (ZAP-0074's Change of 2026-12-22 (2)): `later` into `lines`, a continued line found by its label,
/// one of unknown value by its root.
fn merge(lines: &mut Vec<RecoveredLine>, later: &RecoverOut) {
    for x in &later.lines {
        if x.from.is_none() {
            assert!(lines.iter().all(|l| l.root != x.root), "one line per root");
            lines.push(x.clone());
            continue;
        }
        let l = lines
            .iter_mut()
            .filter(|l| l.nullifier.is_some())
            .find(|l| x.label.map_or(l.root == x.root, |b| l.label == Some(b)))
            .unwrap_or_else(|| panic!("the line of {x:?}"));
        l.spends.extend(x.spends.iter().copied());
        (l.end, l.nullifier) = (x.end, x.nullifier);
        if x.live_v != PoolAmount::Unknown {
            l.live_v = x.live_v;
        }
        if l.outcome == LineRoot::Undetermined {
            l.outcome = x.outcome;
        }
    }
}

/// ZAP-0074's Change of 2026-12-22 (1), (2): each line of a first run handed no spend record returns the entry of its live
/// opening, spent or not, and a second run handed those entries, the spend records and the words they name, with no page
/// and no input of any root, follows every line to the whole run's end: spends, live value, live nullifier.
#[test]
fn recover_continues_from_entry_alone() {
    let (mut roots, mut beside) = ((0, 0), 0);
    for (id, name, set_name, creator) in cases() {
        let (w, h) = (wallet(id), history(&name));
        let (s, sp) = (set(&h, &set_name), spend(w, &h));
        let whole = recover(w, &sp, &h, &s, creator, false, true, &[]);
        let none = Opt {
            spends: Some(vec![]),
            ..Opt::default()
        };
        let first = run_over(w, &sp, &h, &s, creator, false, true, &[], &none);
        for l in &first.lines {
            let followed = l.nullifier.is_some();
            assert_eq!(
                kept_of(&first, l.root.unwrap()).len(),
                usize::from(followed),
                "{name}: {l:?}"
            );
            match l.outcome {
                LineRoot::Own if followed => roots.0 += 1,
                LineRoot::Received { .. } => roots.1 += 1,
                _ => {}
            }
        }
        let o = alone(&s, &first.kept, s.records().spends);
        let later = run_over(w, &sp, &h, &s, creator, false, false, &box_of(&first), &o);
        assert!(later.stale.is_empty(), "{name}: {later:?}");
        let mut got = first.lines.clone();
        merge(&mut got, &later);
        got.sort_by_key(|l| l.root);
        assert_eq!(got, by_root(&whole), "{id} {name}: from the entries alone");
        // a box and nothing new: each line once, from its latest entry, and the box as it was. The whole run's holds a
        // line's head alone; the later run's also the reopenable entry the first run kept, beside its line's head. An
        // ended line's entry is the caller's to hold back: with no spend record given it reads as live
        let ended = |k: &&KeptEntry| {
            let gone = |l: &&RecoveredLine| l.nullifier.is_none();
            whole
                .lines
                .iter()
                .filter(gone)
                .any(|l| l.root == Some(k.position))
        };
        for kept in [&whole.kept, &later.kept] {
            let kept: Vec<KeptEntry> = kept.iter().filter(|k| !ended(k)).cloned().collect();
            let head = |k: &KeptEntry| is_head(k.mark) && k.from.is_some();
            let root = |k: &KeptEntry| {
                kept.iter()
                    .any(|r| !is_head(r.mark) && Some(r.position) == k.from)
            };
            beside += kept.iter().filter(|k| head(k) && root(k)).count();
            let o = alone(&s, &kept, vec![]);
            let handed: Vec<String> = kept.iter().map(|k| k.entry.clone()).collect();
            let again = run_over(w, &sp, &h, &s, creator, false, false, &handed, &o);
            let mut live: Vec<_> = whole
                .lines
                .iter()
                .filter_map(|l| l.nullifier.map(|n| (n, l.end)))
                .collect();
            let mut seen: Vec<_> = again
                .lines
                .iter()
                .map(|l| (l.nullifier.unwrap(), l.end))
                .collect();
            live.sort_unstable_by_key(|x| x.0);
            seen.sort_unstable_by_key(|x| x.0);
            assert_eq!(
                seen.len(),
                live.len(),
                "{id} {name}: one line per live note"
            );
            for x in live
                .iter_mut()
                .filter(|x| matches!(x.1, LineEnd::Waiting(_)))
            {
                x.1 = seen.iter().find(|y| y.0 == x.0).unwrap().1;
            }
            assert_eq!(seen, live, "{id} {name}: one line per live note");
            let (mut was, mut is) = (handed, box_of(&again));
            was.sort_unstable();
            is.sort_unstable();
            assert_eq!(is, was, "{id} {name}: the box as it was");
        }
    }
    assert!(beside > 0, "a root entry beside its line's head");
    assert!(
        roots.0 > 1 && roots.1 > 1,
        "own and received roots: {roots:?}"
    );
}

/// The head of a note is never taken for a later root of its label: b holds a head at `transfer`'s second position and
/// receives the note of that label at its third (`creator_lines`; the leaf at the head's position is the head's, so the
/// recheck passes it). The received line equals the run's with no box, and the head's line is its own, continued from it.
/// The control: the received line's own later head, handed the same way, is taken.
#[cfg(feature = "vectors")]
#[test]
fn head_below_a_later_root_of_its_label_not_taken() {
    let h = history("creator_lines");
    let (s, b) = (set(&h, "full"), wallet(B));
    let (sp, ps) = (spend(b, &h), &positions(&h)["transfer"]);
    let (below, root) = (ps[1], ps[2]);
    let fresh = recover(b, &sp, &h, &s, true, false, false, &[]);
    let line = line_at(&fresh, root);
    let owner = sp.address(1, 1).unwrap();
    let label = line.label.unwrap();
    let (head, leaf) = sp
        .vectors_keep(POOL_MARK_HEAD, below, 7, &label, &[1; 32], true, 1, &owner)
        .unwrap();
    let o = Opt {
        edit: Some((below, leaf)),
        ..Opt::default()
    };
    let out = run_over(b, &sp, &h, &s, true, false, false, &[head], &o);
    assert_eq!(line_at(&out, root), line, "the received line at {root}");
    let own: Vec<_> = out.lines.iter().filter(|l| l.from.is_some()).collect();
    assert_eq!(own.len(), 1, "{out:?}");
    assert_eq!(
        (own[0].from, own[0].root, own[0].end),
        (Some(below), None, LineEnd::Live(below)),
        "the head's own line"
    );
    let own_head = kept_of(&fresh, root);
    let again = run_over(
        b,
        &sp,
        &h,
        &s,
        true,
        false,
        false,
        &own_head,
        &Opt::default(),
    );
    let l = line_at(&again, root);
    assert_eq!((l.end, l.spends.len()), (line.end, 0), "from its own head");
}

/// (5): any partition of the pages into two runs, each handed the spend records, the box the run before returned and the
/// words of that box's entries, equals the whole run.
#[test]
fn recover_partition_equals_the_whole_run() {
    for (id, name, set_name, creator) in cases() {
        let (w, h) = (wallet(id), history(&name));
        let (s, sp) = (set(&h, &set_name), spend(w, &h));
        let whole = recover(w, &sp, &h, &s, creator, false, true, &[]);
        for cut in [1, s.next / 3, s.next / 2, s.next - 1] {
            let o = Opt {
                upto: Some(cut),
                ..Opt::default()
            };
            let first = run_over(w, &sp, &h, &s, creator, false, true, &[], &o);
            let words = named(&s, &first.kept, &[]);
            let o = Opt {
                from: cut,
                words: words.into_iter().filter(|(i, _)| *i < cut).collect(),
                ..Opt::default()
            };
            let later = run_over(w, &sp, &h, &s, creator, false, true, &box_of(&first), &o);
            let mut got = first.lines.clone();
            merge(&mut got, &later);
            got.sort_by_key(|l| l.root);
            assert_eq!(got, by_root(&whole), "{id} {name} cut at {cut}");
        }
    }
}

/// a's own line of `lineage_bundle` (two spends) and the run its entry is taken from: the line's whole form, the first
/// run's entry at its root.
fn own_line() -> (Value, Set, ZetherPoolSpend, RecoveredLine, KeptEntry) {
    let (a, h) = (wallet(A), history("lineage_bundle"));
    let (s, sp) = (set(&h, "final"), spend(a, &h));
    let whole = recover(a, &sp, &h, &s, false, false, true, &[]);
    let l = whole
        .lines
        .iter()
        .find(|l| l.outcome == LineRoot::Own && l.spends.len() == 2);
    let l = l.unwrap().clone();
    let o = Opt {
        spends: Some(vec![]),
        ..Opt::default()
    };
    let first = run_over(a, &sp, &h, &s, false, false, true, &[], &o);
    let k = first
        .kept
        .iter()
        .find(|k| k.root == l.root)
        .unwrap()
        .clone();
    assert_eq!((k.position, k.mark), (l.root.unwrap(), POOL_MARK_HEAD));
    (h, s, sp, l, k)
}

/// Codex L4 row 11: an entry handed alone whose owner is an address of payment KEM version 0 is received under version 0; own
/// is the note index 0 alone (the controls: `a_0`'s entry own, version 1's received under it).
#[cfg(feature = "vectors")]
#[test]
fn recover_version_0_is_received() {
    let (b, h) = (wallet(B), history("lineage_bundle"));
    let (s, sp) = (set(&h, "final"), spend(b, &h));
    let outcome = |version: u64, k: u32| {
        let (lb, r, owner) = (field(5), field(6), sp.address(version, k).unwrap());
        let (e, leaf) = sp
            .vectors_keep(POOL_MARK_HEAD, 0, 7, &lb, &r, false, k, &owner)
            .unwrap();
        let o = Opt {
            words: vec![(0, leaf)],
            versions: Some(vec![0, 1]),
            ..alone(&s, &[], vec![])
        };
        let out = run_over(b, &sp, &h, &s, false, false, true, &[e], &o);
        assert_eq!((out.lines.len(), out.stale.len()), (1, 0), "{out:?}");
        (out.lines[0].outcome, out.lines[0].k)
    };
    let received = |kem_version| LineRoot::Received { kem_version };
    assert_eq!(outcome(0, 3), (received(0), 3), "version 0 is not own");
    assert_eq!(outcome(1, 3), (received(1), 3));
    assert_eq!(outcome(0, 0), (LineRoot::Own, 0));
}

/// Codex L4 row 8: neither a recovered line nor a scanned note prints its live nullifier: each its name
/// alone.
#[test]
fn debug_leaves_the_live_nullifier_out() {
    let (.., l, _) = own_line();
    let nf = [0xab; 32];
    let line = RecoveredLine {
        spends: vec![],
        nullifier: Some(nf),
        ..l
    };
    let note = scaas_ua::wallet::ScanNote {
        position: 1,
        v: 7,
        label: [1; 32],
        passed: false,
        k: 1,
        kem_version: Some(1),
        nullifier: Some(nf),
    };
    let bytes = format!("{:?}", &nf[..4]);
    let bytes = bytes.trim_matches(['[', ']']);
    for x in [format!("{line:?}"), format!("{note:?}")] {
        assert!(!x.contains(bytes), "{x}");
    }
    assert_eq!(format!("{line:?}"), "RecoveredLine { .. }");
    assert_eq!(format!("{note:?}"), "ScanNote { .. }", "its name alone");
    assert!(format!("{nf:?}").contains(bytes), "the control");
}

/// A change past the page its note lies in, its word named by index: followed in one run; the same run without the
/// word waits at the change (the control), the line's entry returned.
#[test]
fn recover_change_two_pages_up_not_waiting() {
    let (h, s, sp, l, _) = own_line();
    let (a, root) = (wallet(A), l.root.unwrap());
    let page = |words| Opt {
        from: root,
        upto: Some(root + 1),
        words,
        ..Opt::default()
    };
    let all = named(&s, &[], &s.records().spends);
    let words = all.into_iter().filter(|(i, _)| *i != root).collect();
    let out = run_over(a, &sp, &h, &s, false, false, true, &[], &page(words));
    assert_eq!(line_at(&out, root), &l);
    let out = run_over(a, &sp, &h, &s, false, false, true, &[], &page(vec![]));
    let x = line_at(&out, root);
    assert_eq!(
        (x.end, x.spends.len()),
        (LineEnd::Waiting(l.spends[0].change_index), 0)
    );
    assert_eq!(x.nullifier, Some(l.spends[0].nf));
    assert_eq!(kept_of(&out, root).len(), 1, "a waiting line's entry");
}

/// A hidden deposit whose value the handle lacks (a full handle): undetermined while unspent, its entry and nullifier
/// returned; a later run handed the entry alone keeps it undetermined, and own once its spend is handed.
#[test]
fn recover_undetermined_settled_by_later_run() {
    let (a, h) = (wallet(A), history("dummy_lineage"));
    let (sp, s, t) = (spend(a, &h), set(&h, "unspent"), set(&h, "spent"));
    let f = full_of(a, &sp);
    let on = |s: &Set, e: &[String], o: Opt<'_>| {
        let o = Opt {
            full: Some(&f),
            ..o
        };
        run_over(a, &sp, &h, s, false, false, false, e, &o)
    };
    let first = on(&s, &[], Opt::default());
    let u = first
        .lines
        .iter()
        .find(|l| l.outcome == LineRoot::Undetermined)
        .unwrap();
    assert_eq!((u.end, u.v), (LineEnd::Untraversed, PoolAmount::Unknown));
    let k: Vec<KeptEntry> = first
        .kept
        .iter()
        .filter(|k| k.root == u.root)
        .cloned()
        .collect();
    assert_eq!((k.len(), k[0].mark), (1, POOL_MARK_HEAD_UNKNOWN));
    let e = [k[0].entry.clone()];
    let same = on(&s, &e, alone(&s, &k, vec![]));
    assert_eq!(same.lines[0].outcome, LineRoot::Undetermined);
    assert_eq!(same.lines[0].nullifier, u.nullifier);
    assert_eq!(same.kept[0].entry, e[0], "as handed");
    // beside its root again: one line, the entry as handed
    let again = on(&s, &e, Opt::default());
    assert_eq!(line_at(&again, u.root.unwrap()), u);
    assert_eq!(kept_of(&again, u.root.unwrap()), e);
    let later = on(&t, &e, alone(&t, &k, t.records().spends));
    let l = &later.lines[0];
    assert_eq!(
        (later.lines.len(), l.outcome, l.root),
        (1, LineRoot::Own, u.root)
    );
    assert_eq!(Some(l.spends[0].nf), u.nullifier);
    // the value known in a later run over the root (the spend handle's own entry of unknown value: no Zether key)
    let blind = run_over(a, &sp, &h, &s, false, false, false, &[], &Opt::default());
    let keyed = recover(a, &sp, &h, &s, false, false, true, &box_of(&blind));
    let fresh = recover(a, &sp, &h, &s, false, false, true, &[]);
    assert_eq!(by_root(&keyed), by_root(&fresh));
    assert!(
        keyed.kept.iter().all(|k| k.mark != POOL_MARK_HEAD_UNKNOWN),
        "superseded"
    );
}

/// (1) (ii): the nullifier each line returns, spend by spend, is the `nf` of the line's next spend record.
#[test]
fn recover_live_nullifier_is_the_later_spend() {
    let (h, s, sp, l, k) = own_line();
    let a = wallet(A);
    let all = s.records().spends;
    let mut kept = vec![k];
    for (i, x) in l.spends.iter().enumerate() {
        let o = alone(
            &s,
            &kept,
            all.iter().filter(|r| r.nf == x.nf).copied().collect(),
        );
        let out = run_over(
            a,
            &sp,
            &h,
            &s,
            false,
            false,
            false,
            &[kept[0].entry.clone()],
            &o,
        );
        let next = l.spends.get(i + 1).map(|y| y.nf).or(l.nullifier);
        assert_eq!(
            (out.lines[0].spends.as_slice(), out.lines[0].nullifier),
            (&l.spends[i..=i], next)
        );
        kept = out.kept.clone();
    }
}

/// (3), (4): each refusal of the words named by index alone, `Argument` before any entry is parsed, their count before
/// any word is read; the whole input is the control.
#[test]
fn recover_named_words_bounds() {
    let (h, s, sp, l, k) = own_line();
    let a = wallet(A);
    let e = [k.entry.clone()];
    let x: Vec<PoolSpendRecord> = s
        .records()
        .spends
        .into_iter()
        .filter(|r| r.nf == l.spends[0].nf)
        .collect();
    let good = alone(&s, std::slice::from_ref(&k), x.clone()).words;
    assert_eq!(good.len(), 2, "one per entry and one per spend record");
    let mut beyond = x.clone();
    beyond[0].record[27..31].copy_from_slice(&u32::try_from(s.next).unwrap().to_be_bytes());
    let mut kind = x.clone();
    kind[0].record[31] = 7; // 5 and 6: with a second auditor (SAU-0033)
    let entry = good
        .iter()
        .find(|(i, _)| *i == k.position)
        .copied()
        .unwrap();
    let change = good
        .iter()
        .find(|(i, _)| *i != k.position)
        .copied()
        .unwrap();
    let other = (0..s.next)
        .find(|i| good.iter().all(|(j, _)| i != j))
        .unwrap();
    let run = |words: Vec<(u64, Word)>, spends: &[PoolSpendRecord], page: Option<u64>| {
        let o = Opt {
            words,
            from: page.unwrap_or(s.next),
            upto: page.map(|p| p + 1),
            ..alone(&s, &[], spends.to_vec())
        };
        try_run_over(a, &sp, &h, &s, false, false, false, &e, &o)
    };
    assert_eq!(
        run(good.clone(), &x, None).unwrap().lines[0].spends.len(),
        1,
        "control"
    );
    let over = [good.clone(), vec![(other, s.leaves()[other as usize])]].concat();
    for (what, words, spends, page) in [
        (
            "a word not below r",
            vec![entry, (change.0, [0xff; 32])],
            &x,
            None,
        ),
        ("an index named twice", vec![entry, entry], &x, None),
        (
            "an index the page covers",
            good.clone(),
            &x,
            Some(k.position),
        ),
        (
            "an index at the leaf count",
            vec![entry, (s.next, change.1)],
            &x,
            None,
        ),
        ("a change at the leaf count", vec![entry], &beyond, None),
        (
            "a kind the contract writes none of",
            good.clone(),
            &kind,
            None,
        ),
        ("more words than entries and records", over, &x, None),
    ] {
        #[cfg(feature = "vectors")]
        let before = (
            scaas_ua::wallet::vectors_pool_entry_parses(),
            scaas_ua::wallet::vectors_pool_word_reads(),
        );
        assert_eq!(
            run(words, spends, page),
            Err(scaas_ua::wallet::Error::Argument),
            "{what}"
        );
        #[cfg(feature = "vectors")]
        {
            assert_eq!(
                scaas_ua::wallet::vectors_pool_entry_parses(),
                before.0,
                "{what}: a key used"
            );
            if what.starts_with("more words") {
                assert_eq!(
                    scaas_ua::wallet::vectors_pool_word_reads(),
                    before.1,
                    "{what}: a word read"
                );
            }
        }
    }
}

/// (2) (review P2-2): a line continued from an entry of known value is named by its label and that entry's position, with
/// no root position, never the entry's own in its place; one of unknown value returns the root it holds and no label. The
/// same lines started at their roots return them (the control).
#[test]
fn recover_continuation_names_line_by_label() {
    let (h, s, sp, l, k) = own_line();
    let a = wallet(A);
    let run = |k: &KeptEntry, h: &Value, s: &Set, sp: &ZetherPoolSpend| {
        let o = alone(s, std::slice::from_ref(k), s.records().spends);
        let e = [k.entry.clone()];
        let out = run_over(a, sp, h, s, false, false, false, &e, &o);
        assert_eq!((out.lines.len(), out.kept.len()), (1, 1), "{out:?}");
        assert_eq!(
            (out.kept[0].root, out.kept[0].from),
            (out.lines[0].root, out.lines[0].from)
        );
        out.lines[0].clone()
    };
    let x = run(&k, &h, &s, &sp);
    assert_eq!((x.root, x.from, x.label), (None, Some(k.position), l.label));
    assert!(l.root.is_some() && l.from.is_none(), "started at its root");
    let h = history("import_lines");
    let (s, sp) = (set(&h, "full"), spend(a, &h));
    let whole = recover(a, &sp, &h, &s, false, false, true, &[]);
    let k = whole
        .kept
        .iter()
        .find(|k| k.mark == POOL_MARK_HEAD_UNKNOWN)
        .unwrap();
    let x = run(k, &h, &s, &sp);
    assert_eq!((x.root, x.from, x.label), (k.root, Some(k.position), None));
    assert_ne!(k.root, Some(k.position), "a head past a spend");
}

/// (3): the entry of a line with no spend whose position holds another word is stale and nothing is derived from it; a
/// received note's entry the same; with the genuine word each is followed (the control).
#[test]
fn recover_entry_without_spend_rechecked() {
    let (h, s, sp, _, own) = own_line();
    let b = wallet(B);
    let bp = spend(b, &h);
    let o = Opt {
        spends: Some(vec![]),
        ..Opt::default()
    };
    let first = run_over(b, &bp, &h, &s, false, false, false, &[], &o);
    let received = first
        .kept
        .iter()
        .find(|k| k.mark == scaas_ua::wallet::POOL_MARK_REOPENABLE)
        .unwrap();
    for (w, sp, k) in [(wallet(A), &sp, &own), (b, &bp, received)] {
        let e = [k.entry.clone()];
        let mut o = alone(&s, std::slice::from_ref(k), s.records().spends);
        let out = run_over(w, sp, &h, &s, false, false, false, &e, &o);
        assert_eq!(
            (out.lines.len(), out.stale.len()),
            (1, 0),
            "control: {out:?}"
        );
        let at = o.words.iter().position(|(i, _)| *i == k.position).unwrap();
        o.words[at].1 = s.leaves()[usize::from(k.position == 0)];
        let out = run_over(w, sp, &h, &s, false, false, false, &e, &o);
        assert_eq!(out.stale, vec![k.position]);
        assert!(out.lines.is_empty() && out.kept.is_empty(), "{out:?}");
    }
}

/// (3): an entry handed to a handle of another UA, pool or tier, or changed in one byte: `Aead`, though a genuine entry
/// lies beside it; the genuine entry alone is followed (the control).
#[test]
fn recover_entry_of_another_scope_is_aead() {
    let (h, s, sp, _, k) = own_line();
    let a = wallet(A);
    let (c, t) = pool(&h);
    let (mut ua, mut token) = (sp.ua(), t);
    (ua[31], token[0]) = (ua[31] ^ 1, token[0] ^ 1);
    let o = || alone(&s, std::slice::from_ref(&k), s.records().spends);
    let run = |sp: &ZetherPoolSpend, e: &[String], o: Opt<'_>| {
        // the transfers and credits are none: only the box is of the handle
        try_run_over(a, sp, &h, &s, false, false, false, e, &o).map(|x| x.lines.len())
    };
    let e = [k.entry.clone()];
    assert_eq!(run(&sp, &e, o()), Ok(1), "control");
    let aead = Err(scaas_ua::wallet::Error::Aead);
    let other_ua = a.zether_pool_spend(ua, c, t).unwrap();
    let other_pool = a.zether_pool_spend(sp.ua(), c, token).unwrap();
    assert_eq!(run(&other_ua, &e, o()), aead, "another UA");
    assert_eq!(run(&other_pool, &e, o()), aead, "another pool");
    let f = full_of(a, &sp);
    let on_full = Opt {
        full: Some(&f),
        ..o()
    };
    assert_eq!(run(&sp, &e, on_full), aead, "another tier");
    let mut changed: Vec<u8> = k.entry.clone().into_bytes();
    changed[20] = if changed[20] == b'A' { b'B' } else { b'A' };
    let two = [k.entry.clone(), String::from_utf8(changed).unwrap()];
    assert_eq!(
        run(&sp, &two, o()),
        aead,
        "one byte changed, beside a genuine entry"
    );
}

/// (3): an entry at or above the leaf count (its checkpoint discarded) is stale, nothing derived from it; a later run
/// handed the root's inputs follows the line again.
#[test]
fn recover_stale_entry_restarts_at_its_root() {
    let (b, h) = (wallet(B), history("import_lines"));
    let (full, s, sp) = (set(&h, "full"), set(&h, "importedAbsent"), spend(b, &h));
    let whole = recover(b, &sp, &h, &full, false, false, false, &[]);
    let past: Vec<KeptEntry> = whole
        .kept
        .iter()
        .filter(|k| k.position >= s.next)
        .cloned()
        .collect();
    assert!(!past.is_empty());
    let e: Vec<String> = past.iter().map(|k| k.entry.clone()).collect();
    let out = run_over(
        b,
        &sp,
        &h,
        &s,
        false,
        false,
        false,
        &e,
        &alone(&s, &[], vec![]),
    );
    assert_eq!(
        out.stale,
        past.iter().map(|k| k.position).collect::<Vec<_>>()
    );
    assert!(out.lines.is_empty() && out.kept.is_empty());
    let again = recover(b, &sp, &h, &s, false, false, false, &[]);
    for k in &past {
        line_at(&again, k.root.unwrap());
    }
}
