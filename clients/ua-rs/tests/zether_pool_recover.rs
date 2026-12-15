// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 22: `poolRecover` (ZAP-0053 "Recovery from the seed and state alone", ZAP-0074) over
//! `smartcontracts/vectors/zether-pool/state.json`'s raw words, read at the pinned layout
//! (`smartcontracts/evm/test/v2/layout/namespaces.json`, `zetherPool` and `zether`). The seeds are `derivations.json`'s
//! (`ua/keys.json` `pq_kat` = a, `bip39_test` = b), each wallet's Zether UA `m/12381/60/0/7`, its native id the EVM key
//! of account 0. The page-set reader is Task 21's (`zether_pool_scan.rs`), copied. UNAUDITED.

use scaas_ua::wallet::{
    DeliveryRecord, LineEnd, LineRoot, Network, PoolAmount, PoolDepositRecord, PoolPages,
    PoolSpendRecord, RecoverInput, RecoverOut, RecoveredLine, RecoveredSpend, Wallet,
    ZetherPoolSpend, POOL_MARK_HEAD, POOL_MARK_HEAD_UNKNOWN,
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
    /// `modes` and the key words of the entry's auditor epoch).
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
                let epoch = self.word(&at(&e, &z(17)));
                let key = if epoch[28..] == modes[6..10] {
                    z(5)
                } else {
                    at(&idx(u64::from(u32::from_be_bytes(epoch[28..].try_into().unwrap()))), &z(16))
                };
                let mut v = json!({"family": "evm", "chainId": 31337, "chainUid": h32(&c),
                    "token": format!("0x{}", hex::encode(t)), "block": 0, "psid": h32(&self.word(&z(6))),
                    "ua": h32(ua), "fromUA": h32(ua), "sendCounter": nonce,
                    "entryWords": self.bytes_words(&at(&e, &z(9))), "entryPtr": h32(&ptr),
                    "modes": h32(&modes), "entryAuditorEpoch": h32(&epoch), "auditorKeyWords": self.bytes_words(&key),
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
/// leaf pages starting at `from`.
#[derive(Default)]
struct Opt {
    spends: Option<Vec<PoolSpendRecord>>,
    edit: Option<(u64, Word)>,
    from: u64,
}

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
    o: &Opt,
) -> RecoverOut {
    let ua = sp.ua();
    let mut p = Pages::of(s);
    if let Some((i, x)) = o.edit {
        p.leaves[i as usize] = x;
    }
    p.leaves.drain(..o.from as usize);
    p.start = o.from;
    let mut r = s.records();
    if let Some(x) = &o.spends {
        r.spends = x.clone();
    }
    let transfers = s.transfers(h, &ua, &r);
    let key = w.zether_key(60, 0, 7).unwrap();
    let y = key.y();
    p.with(|pp| {
        sp.pool_recover(
            &RecoverInput {
                creator,
                group,
                pages: *pp,
                deposits: &r.deposits,
                spends: &r.spends,
                public_nonces: s.pool_nonce(&ua),
                transfers: &transfers,
                zether_y: Some(&y),
                versions: &[1],
                entries,
            },
            zether.then_some(&key),
        )
    })
    .unwrap()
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
        (PoolAmount::Value(V), 1, LineEnd::Live(r[0].root))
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
    let RecoverOut { lines, kept, stale } = &out;
    assert!(stale.is_empty());
    let mut words: Vec<Word> = Vec::new();
    for l in lines {
        let RecoveredLine {
            root: _,
            label,
            v,
            passed: _,
            k: _,
            outcome,
            spends,
            end,
            live_v,
        } = l;
        words.push(*label);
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
            | LineRoot::Undetermined => {}
        }
        match end {
            LineEnd::Live(_) | LineEnd::Ragequit | LineEnd::NotFollowed | LineEnd::Untraversed => {}
        }
        for RecoveredSpend {
            nf,
            kind: _,
            change_index: _,
            w: _,
            fee: _,
        } in spends
        {
            words.push(*nf);
        }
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
                    deposits: &r.deposits,
                    spends: &r.spends,
                    public_nonces: 0,
                    transfers: &[t],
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
        let mut at: Vec<u64> = out.lines.iter().map(|l| l.root).collect();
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
    let all = s.records().spends;
    for (id, zether, n) in [(B, false, 2), (A, true, 1)] {
        let w = wallet(id);
        let sp = spend(w, &h);
        let whole = recover(w, &sp, &h, &s, false, false, zether, &[]);
        let lines: Vec<&RecoveredLine> =
            whole.lines.iter().filter(|l| l.spends.len() > 1).collect();
        assert_eq!(lines.len(), n, "{id}: {whole:?}");
        for l in lines {
            let (mut b, mut got, mut last) = (Vec::new(), Vec::new(), None);
            for x in &l.spends {
                let o = Opt {
                    spends: Some(all.iter().filter(|r| r.nf == x.nf).copied().collect()),
                    ..Opt::default()
                };
                let out = run_over(w, &sp, &h, &s, false, false, zether, &b, &o);
                let ll = out
                    .lines
                    .iter()
                    .find(|y| y.root == l.root)
                    .unwrap_or_else(|| panic!("{id}: the line at {}: {out:?}", l.root));
                got.extend(ll.spends.iter().copied());
                let heads: Vec<_> = out
                    .kept
                    .iter()
                    .filter(|k| k.root == l.root && is_head(k.mark))
                    .collect();
                assert_eq!(heads.len(), 1, "{id}: one head per run: {out:?}");
                assert_eq!(heads[0].entry.len(), scaas_ua::wallet::POOL_ENTRY_LEN);
                b = box_of(&out);
                last = Some(ll.clone());
            }
            let last = last.unwrap();
            assert_eq!(got, l.spends, "{id}: the line at {}", l.root);
            assert_eq!(
                (last.end, last.live_v, last.outcome),
                (l.end, l.live_v, l.outcome),
                "{id}"
            );
        }
    }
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
