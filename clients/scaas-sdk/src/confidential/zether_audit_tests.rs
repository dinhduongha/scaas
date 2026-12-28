// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ABS-0016, ZTX-0032: an auditor's read of one entry, on the fake nodes of `zether_tax_tests.rs`: its taxed token of kind 10 and
//! an ordinary one of kind 2 beside it. The entries are written word by word as the contract stores them, their copies real
//! encryptions; what the contract itself writes is read in `clients/zether-prover/tests/state.rs`. UNAUDITED.
use super::super::super::zether_audit::{
    audit as audit_with, opened, ZetherAuditEntry, ZetherAuditLeg, ZetherAuditLine,
    ZetherAuditPaid, ZetherAuditRead, ZetherAuditReadRequest, ZetherAuditTax,
};
use super::sent::asked;
use super::*;
use scaas_ua::facade::zether::ZetherKey;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

/// A token of kind 2, without a tax record's words of its own.
const PLAIN: &str = "0x5ca00000000000000000000000000000000000c2";
const TOKENS: [&str; 2] = [TOKEN, PLAIN];
/// An entry's event as the fake nodes tell it, and the public fee in it.
const EVENT: &str = "ConfidentialPaymentTaxed(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint256,uint64,bytes32,uint8)";
const FEE: u64 = 9;

fn put_bytes_on(c: &Fake, token: &str, slot: &W, b: &[u8]) {
    put(c, token, slot, &be(2 * b.len() as u64 + 1));
    let d = scaas_ua::keccak256(slot);
    for (i, x) in b.chunks(32).enumerate() {
        let mut w = [0; 32];
        w[..x.len()].copy_from_slice(x);
        put(c, token, &add(&d, i as u64), &w);
    }
}

/// `auditorMode`, whether the token has a list, and its shared auditor: `a` of epoch `epoch`, after `before` of epoch 0.
fn audited_by(c: &Fake, token: &str, mode: u8, list: bool, a: u32, before: Option<u32>) {
    let mut w = [0u8; 32];
    (w[10], w[5], w[9]) = (mode, u8::from(list), u8::from(before.is_some()));
    put(c, token, &ROOT, &w);
    put_bytes_on(c, token, &add(&ROOT, 5), &who(a).1);
    if let Some(b) = before {
        let kept = map_slot(&be(0), &add(&ROOT, 16));
        put_bytes_on(c, token, &kept, &who(b).1);
    }
    for a in [LISTED, RELAYER2] {
        let e = map_slot(&ua(a), &add(&ROOT, 20));
        put(c, token, &e, &be(u64::from(list)));
        put_bytes_on(c, token, &add(&e, 1), &who(a).1);
    }
}

/// How the contract keeps an entry.
#[derive(Clone, Copy, PartialEq)]
enum Form {
    Single,
    /// several recipients, inline
    Bundle,
    /// several recipients, behind a pointer with its memo
    Compact,
    /// behind a pointer, with a tax record
    Taxed,
}

/// An entry to write: the buyer's, at its counter `n`. A leg to nobody pays the token's pool.
#[derive(Clone)]
struct Made {
    token: &'static str,
    n: u64,
    form: Form,
    legs: Vec<(Option<u32>, u64)>,
    /// whose copies it has, `None`: none
    to: Option<u32>,
    line: ZetherAuditLine,
}

fn made(token: &'static str, n: u64, form: Form, legs: &[(u32, u64)]) -> Made {
    Made {
        token,
        n,
        form,
        legs: legs.iter().map(|(a, v)| (Some(*a), *v)).collect(),
        to: Some(AUDITOR),
        line: ZetherAuditLine::Shared { epoch: 0 },
    }
}

/// An ordinary transfer on the token of kind 2 and a taxed payment on the one of kind 10.
fn both(n: u64) -> [Made; 2] {
    [
        made(PLAIN, n, Form::Single, &[(SELLER, 500)]),
        made(TOKEN, n, Form::Taxed, &[(SELLER, 500), (TAX, 50)]),
    ]
}

impl Made {
    fn reference(&self) -> W {
        let (uid, token) = (w32(&uid()).unwrap(), addr(self.token));
        zether_prover::schnorr::entry_ref(CHAIN_ID, &uid, &token, &ua(BUYER), self.n)
    }

    fn slot(&self, field: u64) -> W {
        map_slot(&self.reference(), &add(&ROOT, field))
    }

    fn listed(mut self) -> Self {
        (self.to, self.line) = (Some(LISTED), ZetherAuditLine::Listed);
        self
    }

    /// Writes it on every node, with what each entry records of its auditor on a token with a list or without.
    fn on(&self, t: &T) -> &Self {
        let uid = w32(&uid()).unwrap();
        let mut record = vec![7u8; 16];
        for (who_, amount) in &self.legs {
            record.extend(match who_ {
                Some(a) => who(*a).1,
                None => zether_prover::pool::h_pool_bytes(&uid, &addr(self.token)).to_vec(),
            });
            let paid = cipher(who_.unwrap_or(SELLER), *amount);
            let copy = self.to.map(|a| cipher(a, *amount));
            let [c, d] = copy.unwrap_or_else(|| [vec![0; 128], vec![0; 128]]);
            record.extend(&paid[0]);
            // the single format has one `D`
            if self.form == Form::Single {
                record.extend(if self.to.is_some() { &d } else { &paid[1] });
                record.extend(c);
            } else {
                record.extend(&paid[1]);
                record.extend(c);
                record.extend(d);
            }
        }
        t.all(|c| {
            let mut meta = [0u8; 32];
            let mut named = [0; 32];
            match (self.to, self.line) {
                (None, _) => {}
                (Some(_), ZetherAuditLine::Shared { epoch }) => {
                    meta[24..].copy_from_slice(&epoch.to_be_bytes());
                    // said beside the epoch where the token has a list
                    meta[26] = get(c, self.token, &ROOT)[5];
                }
                (Some(a), ZetherAuditLine::Listed) => named = ua(a),
            }
            c.lock().unwrap().logs.push(self.event());
            put(c, self.token, &self.slot(17), &meta);
            put(c, self.token, &self.slot(24), &named);
            // every transfer has its record but the one into the pool
            let mut w = [0u8; 32];
            if self.legs.iter().all(|(who_, _)| who_.is_some()) {
                w[2..10].copy_from_slice(&self.n.to_be_bytes());
                put(c, self.token, &self.slot(18), &w);
                put(c, self.token, &add(&self.slot(18), 1), &ua(BUYER));
            }
            if matches!(self.form, Form::Single | Form::Bundle) {
                put_bytes_on(c, self.token, &self.slot(9), &record);
                return;
            }
            let mut ptr = [0xe5; 20];
            ptr[11] = addr(self.token)[19];
            ptr[12..].copy_from_slice(&self.n.to_be_bytes());
            put(c, self.token, &self.slot(10), &pad(&ptr));
            let code = [&[0u8][..], &record].concat();
            c.lock().unwrap().code.insert(hex(&ptr), hex(&code));
            let mut memo = vec![3; zether_prover::zether::memo_len(self.legs.len())];
            memo[..16].copy_from_slice(&record[..16]);
            put_bytes_on(c, self.token, &self.slot(11), &memo);
            if self.form == Form::Taxed {
                w[10] = (u8::from(self.to.is_some()) << 1) | u8::from(self.legs.len() == 3);
                w[11] = 1;
                let at = self.slot(18);
                put(c, self.token, &at, &w);
                put(c, self.token, &add(&at, 2), &[self.n as u8; 32]);
            }
        });
        self
    }

    /// The entry's event, the one place its public fee is told.
    fn event(&self) -> Value {
        let mut log = fake_chain::executed_log(self.token, "0x", 1, false);
        log["topics"][0] = json!(fake_chain::keccak_hex(EVENT.as_bytes()));
        log["topics"][1] = json!(hex(&self.reference()));
        log["data"] = json!(hex(&be(FEE)));
        log
    }

    fn q(&self, t: &T, account: u32) -> ZetherAuditReadRequest {
        ZetherAuditReadRequest {
            seed: t.seed.clone(),
            account,
            chain: "local".into(),
            token: self.token.into(),
            from_ua: hex(&ua(BUYER)),
            send_counter: self.n,
            table_bits: Some(18),
            bound_bits: Some(18),
        }
    }

    /// What its auditor must be told, at the final block of the nodes.
    fn want(&self, t: &T) -> ZetherAuditRead {
        let block = t.nodes[0].lock().unwrap().finalized;
        let account = |a: u32| hex(&ua(a));
        ZetherAuditRead {
            entry_ref: hex(&self.reference()),
            from_ua: account(BUYER),
            send_counter: self.n,
            entry: match self.form {
                Form::Single => ZetherAuditEntry::Single,
                Form::Taxed => ZetherAuditEntry::Taxed,
                _ => ZetherAuditEntry::Multi,
            },
            auditor: account(self.to.unwrap()),
            line: self.line,
            legs: self
                .legs
                .iter()
                .map(|(a, amount)| ZetherAuditLeg {
                    to: a.map_or(ZetherAuditPaid::Pool, |a| ZetherAuditPaid::Account {
                        ua: account(a),
                    }),
                    amount: Some(amount.to_string()),
                })
                .collect(),
            tax: (self.form == Form::Taxed).then(|| ZetherAuditTax {
                tax_class: 1,
                payee: account(SELLER),
                tax_account: account(TAX),
                fee_payee: (self.legs.len() == 3).then(|| account(RELAYER)),
                pay_id: hex(&[self.n as u8; 32]),
            }),
            block,
            block_hash: fake_chain::hash_of(block),
        }
    }
}

/// The nodes with the ordinary token beside the taxed one, both under the shared auditor and `list`.
async fn nodes(list: bool) -> T {
    let t = T::one().await;
    ready(&t, list);
    t
}

fn ready(t: &T, list: bool) {
    t.all(|c| {
        let mut rec = [0u8; 32];
        (rec[29], rec[31]) = (2, 1);
        let slot = add(&map_slot(&pad(&addr(PLAIN)), &be(8)), 1);
        put(c, FACTORY, &slot, &rec);
        let psid = get(c, TOKEN, &add(&ROOT, 6));
        put(c, PLAIN, &add(&ROOT, 6), &psid);
        let mut c_ = c.lock().unwrap();
        let code = c_.code[TOKEN].clone();
        c_.code.insert(PLAIN.into(), code);
        drop(c_);
        for token in TOKENS {
            audited_by(c, token, 1, list, AUDITOR, None);
        }
    });
}

async fn audit(t: &T, q: &ZetherAuditReadRequest) -> Result<ZetherAuditRead, SdkError> {
    t.s.confidential().zether_audit_read(q.clone()).await
}

/// `q` refused with `want` by public words alone: what the facade is given, if it is asked at all, is refused by the step that
/// has no key (`prepare`; `clients/ua-rs/tests/facade_zether_state.rs` counts the key's uses there).
async fn refused(t: &T, what: &str, q: &ZetherAuditReadRequest, want: &str) {
    let calls = Arc::new(AtomicUsize::new(0));
    let n = calls.clone();
    let got = audit_with(&t.s, q, move |k: &ZetherKey, w: &[u8]| {
        n.fetch_add(1, SeqCst);
        let v = serde_json::from_slice(w).unwrap();
        let y = zether_prover::curve::decode_point(&k.y()).unwrap();
        assert!(zether_prover::state::prepare("auditorRead", &v, &y).is_err());
        opened(k, w)
    });
    assert_eq!(code(got.await), want, "{what}");
    let asked = usize::from(want == "Argument");
    assert_eq!(
        calls.load(SeqCst),
        asked,
        "{what}: how often the key's call"
    );
}

/// Every form of an entry, under the shared auditor of a token without a list and with one, and under a listed one: what it is,
/// who it pays, every leg's amount, a decoy's 0 among them, and the final block.
#[tokio::test(flavor = "multi_thread")]
async fn zether_audit_read_opens_the_named_entry() {
    for list in [false, true] {
        let t = nodes(list).await;
        let mut all = vec![];
        for (n, token) in [(0, TOKEN), (100, PLAIN)] {
            let several = [(SELLER, 40), (TAX, 0), (RELAYER, 7)];
            all.push(made(token, n, Form::Single, &[(SELLER, 500)]));
            all.push(made(token, n + 1, Form::Bundle, &several));
            all.push(made(token, n + 2, Form::Compact, &several));
        }
        let mut deposit = made(TOKEN, 3, Form::Bundle, &[]);
        deposit.legs = vec![(None, 250)];
        all.push(deposit);
        let paid = [(SELLER, 500), (TAX, 50), (RELAYER, 5)];
        all.push(made(TOKEN, 4, Form::Taxed, &paid[..2]));
        all.push(made(TOKEN, 5, Form::Taxed, &paid));
        if list {
            let mut more: Vec<_> = all.iter().cloned().map(Made::listed).collect();
            more.iter_mut().for_each(|m| m.n += 10);
            all.extend(more);
        }
        for m in &all {
            m.on(&t);
        }
        for m in &all {
            let got = audit(&t, &m.q(&t, m.to.unwrap())).await.unwrap();
            // `Debug` shows no leg
            assert_eq!(got.legs, m.want(&t).legs, "{} at {}", m.token, m.n);
            assert_eq!(got, m.want(&t));
            // the public fee is in the entry's event alone
            let mut fields = Default::default();
            names(&serde_json::to_value(&got).unwrap(), &mut fields);
            fields.retain(|f| f.contains("fee") && f != "fee_payee");
            assert!(fields.is_empty(), "{fields:?}");
        }
    }
}

/// Another auditor's entry, one without a copy, one whose words are another's or not all there: refused by public words, each
/// beside the read that opens.
#[tokio::test(flavor = "multi_thread")]
async fn zether_audit_read_refuses_before_the_key() {
    let t = nodes(true).await;
    for m in both(1) {
        let m = m.listed();
        let own = m.on(&t).q(&t, LISTED);
        assert_eq!(audit(&t, &own).await.unwrap().legs, m.want(&t).legs);
        for a in [RELAYER2, AUDITOR, BUYER, SELLER] {
            refused(&t, "another's", &m.q(&t, a), "Argument").await;
        }
        t.all(|c| put(c, m.token, &m.slot(24), &[0; 32]));
        refused(&t, "a zero for the auditor", &own, "Argument").await;
        refused(&t, "nor the shared one's", &m.q(&t, AUDITOR), "Argument").await;
        m.on(&t);
        assert_eq!(code(audit(&t, &own).await), "Ok", "the word is back");
        // another counter, another sender: no entry there
        let mut other = own.clone();
        other.send_counter = 77;
        refused(&t, "no entry", &other, "Argument").await;
        let mut other = own.clone();
        other.from_ua = hex(&ua(SELLER));
        refused(&t, "another sender", &other, "Argument").await;
        let mut other = own.clone();
        other.table_bits = Some(99);
        assert_eq!(code(audit(&t, &other).await), "Argument", "no such table");
    }

    // the shared line's key replaced: the entry stays the first one's
    let t = nodes(false).await;
    for m in both(2) {
        m.on(&t);
        t.all(|c| audited_by(c, m.token, 1, false, RELAYER2, Some(AUDITOR)));
        refused(&t, "the replaced key's", &m.q(&t, RELAYER2), "Argument").await;
        let got = audit(&t, &m.q(&t, AUDITOR)).await.unwrap();
        assert_eq!(got, m.want(&t), "the earlier key reads its own");
        let mut late = Made { n: 3, ..m.clone() };
        (late.to, late.line) = (Some(RELAYER2), ZetherAuditLine::Shared { epoch: 1 });
        let got = audit(&t, &late.on(&t).q(&t, RELAYER2)).await.unwrap();
        assert_eq!(got, late.want(&t), "the key of now reads its own");
        refused(&t, "another epoch", &late.q(&t, AUDITOR), "Argument").await;
    }

    // the auditor left out, on a token that lets it be and on one that has none
    let t = nodes(false).await;
    for m in both(4) {
        for mode in [2, 0] {
            t.all(|c| audited_by(c, m.token, mode, false, AUDITOR, None));
            let bare = Made {
                to: None,
                ..m.clone()
            };
            refused(&t, "no copy", &bare.on(&t).q(&t, AUDITOR), "Argument").await;
        }
        t.all(|c| audited_by(c, m.token, 2, false, AUDITOR, None));
        let got = audit(&t, &m.on(&t).q(&t, AUDITOR)).await;
        assert_eq!(code(got), "Ok", "with its copy");
    }
}

/// ZTX-0032: a tax record that is another payment's opens nothing, and neither does a contract the factory does not know.
#[tokio::test(flavor = "multi_thread")]
async fn zether_audit_read_refuses_foreign_records_and_tokens() {
    let t = nodes(false).await;
    let [plain, one] = both(1);
    let [_, two] = both(2);
    for m in [&plain, &one, &two] {
        m.on(&t);
        assert_eq!(code(audit(&t, &m.q(&t, AUDITOR)).await), "Ok", "control");
    }
    let c = &t.nodes[0];
    for i in 0..3 {
        let w = get(c, TOKEN, &add(&two.slot(18), i));
        put(c, TOKEN, &add(&one.slot(18), i), &w);
    }
    refused(&t, "another's record", &one.q(&t, AUDITOR), "Argument").await;
    one.on(&t);
    put(c, TOKEN, &add(&one.slot(18), 1), &ua(SELLER));
    refused(&t, "another sender's", &one.q(&t, AUDITOR), "Argument").await;
    // a transfer that is answered with a tax record, and one without its own
    put(c, PLAIN, &add(&plain.slot(18), 2), &[1; 32]);
    refused(&t, "a payId alone", &plain.q(&t, AUDITOR), "Argument").await;
    plain.on(&t);
    put(c, PLAIN, &add(&plain.slot(18), 2), &[0; 32]);
    assert_eq!(code(audit(&t, &plain.q(&t, AUDITOR)).await), "Ok", "whole");
    put(c, PLAIN, &add(&plain.slot(18), 1), &[0; 32]);
    refused(&t, "no record", &plain.q(&t, AUDITOR), "Argument").await;
    for m in both(3) {
        m.on(&t);
        let slot = add(&map_slot(&pad(&addr(m.token)), &be(8)), 1);
        let rec = get(c, FACTORY, &slot);
        // no record, a kind that is no Zether token's
        let mut other = rec;
        other[29] = 1;
        for r in [[0; 32], other] {
            put(c, FACTORY, &slot, &r);
            let q = m.q(&t, AUDITOR);
            refused(&t, "not the factory's", &q, "TokenUncatalogued").await;
        }
        put(c, FACTORY, &slot, &rec);
        let was = {
            let mut c = c.lock().unwrap();
            c.code.insert(m.token.into(), "0x6001".into())
        };
        let q = m.q(&t, AUDITOR);
        refused(&t, "not a clone", &q, "TokenUncatalogued").await;
        // a clone whose environment names another chain (`clone_env`: 45 bytes, then the chain's identity)
        let was = was.unwrap();
        let mut other = unhex(&was).unwrap();
        other[45] ^= 1;
        c.lock().unwrap().code.insert(m.token.into(), hex(&other));
        refused(&t, "another chain's", &q, "ChainProfileMismatch").await;
        c.lock().unwrap().code.insert(m.token.into(), was);
        assert_eq!(code(audit(&t, &q).await), "Ok", "it is the factory's");
    }
}

/// The names of every field of `v`, at any depth.
fn names(v: &Value, out: &mut std::collections::BTreeSet<String>) {
    match v {
        Value::Object(o) => o.iter().for_each(|(k, x)| {
            out.insert(k.clone());
            names(x, out);
        }),
        Value::Array(a) => a.iter().for_each(|x| names(x, out)),
        _ => {}
    }
}

/// ARCH-POS-0013: amounts alone. What the facade answers has no opening, and what a log line would hold has no amount.
#[tokio::test(flavor = "multi_thread")]
async fn zether_audit_read_returns_no_opening() {
    let t = nodes(false).await;
    for m in both(1) {
        m.on(&t);
        let told = Arc::new(std::sync::Mutex::new(vec![]));
        let kept = told.clone();
        let q = m.q(&t, AUDITOR);
        let got = audit_with(&t.s, &q, move |k: &ZetherKey, w: &[u8]| {
            let r = opened(k, w);
            kept.lock().unwrap().push(r.clone().unwrap());
            r
        });
        let got = got.await.unwrap();
        let told = told.lock().unwrap().clone();
        assert_eq!(told.len(), 1, "one use of the key");
        let mut fields = Default::default();
        names(&serde_json::from_str(&told[0]).unwrap(), &mut fields);
        let mut want: Vec<&str> =
            "amount auditor entryRef epoch fromUA legs sendCounter single tax toUA ua"
                .split(' ')
                .collect();
        if m.form == Form::Taxed {
            want.extend("feePayee payId payee payer taxAccount taxClass".split(' '));
        }
        assert_eq!(fields, want.iter().map(|s| s.to_string()).collect());
        let mut fields = Default::default();
        names(&serde_json::to_value(&got).unwrap(), &mut fields);
        assert!(!fields.iter().any(|f| f.contains("open")), "{fields:?}");
        let line = format!("{got:?}");
        assert!(line.contains("ZetherAuditLeg") && !line.contains("amount"));
        assert!(!line.contains("\"500\"") && !line.contains("\"50\""));
    }
}

/// A leg above the caller's bound is told as that, beside the legs that open, and is no amount.
#[tokio::test(flavor = "multi_thread")]
async fn zether_audit_read_unopened_leg_is_reported() {
    let t = nodes(false).await;
    let taxed = [(SELLER, 1_000), (TAX, 100), (RELAYER, 5)];
    let several = [(SELLER, 40), (TAX, 1_000), (RELAYER, 0)];
    for (m, above) in [
        (made(TOKEN, 1, Form::Taxed, &taxed), 0),
        (made(PLAIN, 1, Form::Bundle, &several), 1),
    ] {
        let mut q = m.on(&t).q(&t, AUDITOR);
        q.bound_bits = Some(9);
        let mut want = m.want(&t);
        assert_eq!(audit(&t, &m.q(&t, AUDITOR)).await.unwrap(), want);
        want.legs[above].amount = None;
        assert_eq!(audit(&t, &q).await.unwrap(), want);
    }
}

/// What is asked is decided before the key and says nothing of what opened: an entry that opens, one with a leg above the bound,
/// one that is another's. A tax record's words are asked for at every entry.
#[tokio::test(flavor = "multi_thread")]
async fn zether_audit_read_same_requests() {
    let t = nodes(false).await;
    let c = &t.nodes[0];
    for m in both(1) {
        m.on(&t);
        let q = m.q(&t, AUDITOR);
        audit(&t, &q).await.unwrap();
        let mut low = q.clone();
        low.bound_bits = Some(8);
        let (other, mut traces) = (m.q(&t, RELAYER), vec![]);
        for (q, want) in [(&q, "Ok"), (&low, "Ok"), (&other, "Argument")] {
            asked(c);
            let at_the_key = Arc::new(AtomicUsize::new(0));
            let (n, node) = (at_the_key.clone(), c.clone());
            let got = audit_with(&t.s, q, move |k: &ZetherKey, w: &[u8]| {
                n.store(node.lock().unwrap().requests.len(), SeqCst);
                opened(k, w)
            });
            assert_eq!(code(got.await), want);
            let all = c.lock().unwrap().requests.len();
            assert_eq!(at_the_key.load(SeqCst), all, "none after the key");
            traces.push(asked(c));
        }
        assert!(traces[0].len() > 10);
        assert_eq!(traces[0], traces[1], "a leg that does not open");
        assert_eq!(traces[0], traces[2], "another's");
        for i in 0..3 {
            let slot = hex(&add(&m.slot(18), i));
            let one = |(method, p): &&(String, Value)| {
                method == "eth_getStorageAt" && p[1].as_str() == Some(&slot)
            };
            assert_eq!(traces[0].iter().filter(one).count(), 1, "tax word {i}");
        }
        let refs = [m.reference()].map(|r| hex(&r)[2..].to_owned());
        assert!(!traces[0].iter().any(|(k, _)| k == "eth_getLogs"));
        assert!(
            !format!("{:?}", traces[0]).contains(&refs[0]),
            "slots alone"
        );
    }
}

/// Every word is the final block's, which the answer names: an entry that landed after it is not there yet. A discovered node
/// serves it under the majority option alone, among three with a named one.
#[tokio::test(flavor = "multi_thread")]
async fn zether_audit_read_final_block_only() {
    let t = nodes(false).await;
    let c = &t.nodes[0];
    let last = c.lock().unwrap().finalized;
    for m in both(1) {
        m.on(&t);
        // the entry's record is on chain from `last + 2` on
        let slots = [9, 10].map(|f| hex(&m.slot(f)));
        let early: Vec<String> = (last..last + 2).map(fake_chain::hash_of).collect();
        {
            let mut c = c.lock().unwrap();
            (c.finalized, c.head) = (last, last + 3);
            c.on_rpc = Some(Arc::new(move |_, r| {
                let p = &r["params"];
                let at = |v: &Value, all: &[String]| all.iter().any(|x| v.as_str() == Some(x));
                let hidden = r["method"] == "eth_getStorageAt"
                    && at(&p[1], &slots)
                    && at(&p[2]["blockHash"], &early);
                hidden.then(|| json!({"result": hex(&[0; 32])}))
            }));
        }
        asked(c);
        refused(&t, "not final", &m.q(&t, AUDITOR), "Argument").await;
        let mut pinned = 0;
        for (method, params) in asked(c) {
            let at = match method.as_str() {
                "eth_getStorageAt" => &params[2],
                "eth_getCode" | "eth_call" => &params[1],
                _ => continue,
            };
            assert_eq!(at["blockHash"], json!(fake_chain::hash_of(last)));
            pinned += 1;
        }
        assert!(pinned > 10);
        c.lock().unwrap().finalized = last + 2;
        let got = audit(&t, &m.q(&t, AUDITOR)).await.unwrap();
        assert_eq!(got, m.want(&t), "it is final now");
        assert_eq!(got.block, last + 2);
        c.lock().unwrap().on_rpc = None;
    }
    // a list of discovered nodes alone has none to hold their answer to (ARCH-POS-0015; `scaas-rpc`'s rule)
    for (n, named, policy, want) in [
        (1, false, Policy::Failover, "NoTrustedEndpoint"),
        (3, false, Policy::Failover, "NoTrustedEndpoint"),
        (3, false, Policy::StrictMajority, "NoTrustedEndpoint"),
        (3, true, Policy::StrictMajority, "Ok"),
    ] {
        let mut t = T::over(n, Class::Discovered, policy, vec![]).await;
        if named {
            t.chain_profile.rpc[0].class = Class::Named;
            t = t.restarted().await;
        }
        ready(&t, false);
        for m in both(1) {
            m.on(&t);
            t.nodes.iter().for_each(|c| drop(asked(c)));
            let got = audit(&t, &m.q(&t, AUDITOR)).await;
            assert_eq!(code(got), want, "{n} {named} {policy:?}");
            let words = |c: &Fake| asked(c).iter().any(|(k, _)| k == "eth_getStorageAt");
            let served = t.nodes.iter().filter(|c| words(c)).count();
            // the majority reads through a discovered node too; no word is asked of one that may not serve
            assert_eq!(served >= 2, named, "{served} of {n} asked");
            assert_eq!(served == 0, !named, "{served} of {n} asked");
        }
    }
}
