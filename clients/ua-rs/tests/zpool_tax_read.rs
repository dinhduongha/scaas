// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! zether-pool-tax P11: the kind-4 branches of the pool's readers (ZPX-0012) over the words a taxed payment leaves in state. The
//! payer's seed finds its line, the split, the parties and its envelopes; each receiver its own leg alone; the auditor one copy per
//! leg. Words of another payment, and a bare ciphertext, are refused with no key used. UNAUDITED.
#[path = "support/zpool_tax.rs"]
mod zpool_tax;
#[path = "support/ztax.rs"]
mod ztax;
use scaas_ua::facade::tax_read::*;
use scaas_ua::facade::zether::{vectors_key_uses, ZetherKey};
use scaas_ua::facade::zether_pool::link::LinkCredit;
use scaas_ua::facade::zether_pool::tree::TreeState;
use scaas_ua::facade::zether_tax::*;
use scaas_ua::wallet::{
    Error, LineEnd, NoteOpening, PoolAmount, PoolDepositRecord, PoolPages, PoolSpendRecord,
    PoolTaxPayment, RecoverInput, RecoverOut, Result, WithdrawArgs, WithdrawPayout,
    ZetherPoolSpend, POOL_MARK_HEAD,
};
use serde_json::{json, Value};
use zether_prover::state::POOL_ROOT;
use zpool_tax::*;
use ztax::*;

fn slot(nf: &Word, at: u8, inner: u8) -> Word {
    let mut base = POOL_ROOT;
    base[31] += at;
    let mut s = scaas_ua::keccak256(&[&nf[..], &base].concat());
    s[31] = s[31].checked_add(inner).unwrap();
    s
}
fn word(s: Word, w: &[u8]) -> Value {
    json!({"slot": hw(&s), "word": hw(w)})
}
fn blob(address: &[u8; 20], data: &[u8]) -> Value {
    json!({"address": hw(address), "code": hw(&[&[0], data].concat())})
}

/// The words `ZetherPoolTaxLib` writes for `p`, as the reader with key `k` asks for them.
fn words(x: &World, k: &ZetherKey, p: &PoolTaxPayment) -> Value {
    let (s, o) = (&p.statement, &p.out);
    let (credit_at, env_at) = ([0xC1; 20], [0xC2; 20]);
    let mut record = Vec::new();
    for (y, l) in s.keys.iter().zip(&o.legs) {
        for q in [y, &l.c, &o.d_w, &l.c_a, &l.d_a] {
            record.extend_from_slice(q);
        }
    }
    let mut w = [0u8; 32];
    w[8..12].copy_from_slice(&(s.key_epoch as u32).to_be_bytes());
    w[12..].copy_from_slice(&credit_at);
    let mut flags = u8::from(o.legs.len() == 3) | u8::from(o.legs[0].c_a != [0; 128]) << 1;
    let mut data = Vec::new();
    for e in &o.envelopes {
        flags |= 4 << e.role as u8;
        data.extend_from_slice(&e.bytes);
        data.extend(e.kem_version.to_be_bytes());
    }
    let mut t = [0u8; 32];
    (t[31], t[30]) = (s.tax_class, flags);
    if !data.is_empty() {
        t[10..30].copy_from_slice(&env_at);
    }
    let mut memo = [0u8; 32];
    memo[8..].copy_from_slice(&o.split_memo);
    let b = &s.block;
    let tax: Vec<Value> = [t, b.payee, b.tax_account, b.fee_payee, b.pay_id, memo]
        .iter()
        .zip(0..)
        .map(|(w, i)| word(slot(&o.nf, 172, i), w))
        .collect();
    let mut v = x.location(k);
    v["nf"] = json!(hw(&o.nf));
    v["creditWords"] = json!([word(slot(&o.nf, 171, 0), &w)]);
    v["blob"] = blob(&credit_at, &record);
    v["taxWords"] = tax.into();
    if !data.is_empty() {
        v["envelopeBlob"] = blob(&env_at, &data);
    }
    v["tableBits"] = json!(18);
    v["boundBits"] = json!(20);
    v
}
/// alice's own payment's, with the KEM keys the entry's versions hold.
fn own_words(x: &World, p: &PoolTaxPayment) -> Value {
    let mut v = words(x, &x.alice, p);
    v["kemPkPayee"] = json!(hw(&x.bob.kem_pk[0]));
    v["kemPkTax"] = json!(hw(&x.dave.kem_pk[1]));
    v
}

/// The spend record of `kind` whose change is at `ci`; `w` public or 0.
fn spend_record(nf: Word, kind: u8, ci: u32, w: u64, fee: u64, w_memo: Word) -> PoolSpendRecord {
    let mut r = [0u8; 32];
    r[31] = kind;
    r[27..31].copy_from_slice(&ci.to_be_bytes());
    r[19..27].copy_from_slice(&w.to_be_bytes());
    r[11..19].copy_from_slice(&fee.to_be_bytes());
    PoolSpendRecord {
        nf,
        record: r,
        w_memo,
    }
}

/// The pool as a reader's pages give it.
struct Pool {
    creator: bool,
    leaves: Vec<Word>,
    deposits: Vec<PoolDepositRecord>,
    spends: Vec<PoolSpendRecord>,
}
impl Pool {
    fn new(x: &World, l: &Landed, creator: bool) -> Pool {
        let mut reference = [0u8; 32];
        reference[..8].copy_from_slice(&V.to_be_bytes());
        reference[8..24].copy_from_slice(&l.salt);
        Pool {
            creator,
            leaves: vec![l.leaf],
            deposits: vec![PoolDepositRecord {
                label: l.label,
                depositor: x.alice.ua(),
                reference,
                leaf_index: 0,
                source: 2,
            }],
            spends: Vec::new(),
        }
    }
    fn count(&self) -> u32 {
        self.leaves.len() as u32
    }
    fn paid(&mut self, p: &PoolTaxPayment) {
        let (o, ci) = (&p.out, self.count());
        self.spends
            .push(spend_record(o.nf, 4, ci, 0, p.statement.fee, o.wmemo));
        self.leaves.push(o.change_leaf);
    }
    fn input<'a>(&'a self, credits: &'a [Value], y: &'a [u8]) -> RecoverInput<'a> {
        RecoverInput {
            creator: self.creator,
            group: false,
            pages: PoolPages {
                start: 0,
                leaves: &self.leaves,
                next_index: self.count().into(),
                deliveries: &[],
            },
            words: &[],
            delivery_first: Some(0),
            delivery_count: Some(0),
            deposits: &self.deposits,
            spends: &self.spends,
            public_nonce_first: 0,
            public_nonces: 8,
            transfers: &[],
            credits,
            zether_y: Some(y),
            versions: &[1],
            entries: &[],
        }
    }
    fn read(
        &self,
        h: &ZetherPoolSpend,
        k: &ZetherKey,
        with_key: bool,
        credits: &[Value],
    ) -> Result<RecoverOut> {
        let y = k.y();
        h.pool_recover(&self.input(credits, &y), with_key.then_some(k))
    }
}

fn sealed_payment(x: &World) -> TaxPayment {
    TaxPayment {
        reference: PayReference::Sealed {
            meta: meta(),
            to: SealTo::PayeeAndTaxAccount,
        },
        ..payment(x)
    }
}

/// The pages alone: the payer's split, parties and references are the ones sent, under both ragequit modes; each receiver's result
/// holds its own leg and no other.
#[test]
fn zpool_tax_recovery_pages_only() {
    let x = world();
    let h = spend(&x);
    for creator in [false, true] {
        let l = deposit(&x, &h, 7, creator);
        let p = pay(&h, &l, creator, &x.read(), &sealed_payment(&x)).unwrap();
        let mut pool = Pool::new(&x, &l, creator);
        pool.paid(&p);
        let out = pool
            .read(&h, &x.alice, false, &[own_words(&x, &p)])
            .unwrap();
        let line = &out.lines[0];
        assert_eq!(
            (line.spends[0].kind, line.spends[0].w, line.spends[0].fee),
            (4, PoolAmount::Value(555), 5)
        );
        assert_eq!(line.end, LineEnd::Live(1));
        assert_eq!(line.live_v, PoolAmount::Value(V - 560));
        let [paid] = out.paid.as_slice() else {
            panic!("one payment")
        };
        assert_eq!(paid.split, [500, 50, 5].map(PoolAmount::Unverified));
        assert_eq!(
            (paid.payee, paid.tax_account, paid.fee_payee),
            (x.bob.ua, x.dave.ua, Some(x.erin.ua))
        );
        assert_eq!((paid.tax_class, paid.pay_id), (1, p.shown.pay_id));
        for r in &paid.references {
            let SentReference::Opened(r) = r else {
                panic!("re-opened")
            };
            assert_eq!((r.pay_no, r.salt), (meta().pay_no, meta().salt));
        }
        assert!(out.taxed.is_empty(), "alice is no receiver");
        assert!(!format!("{paid:?}").contains("500"));

        // the recipient's key at the recorded version replaced, or not read: no reference is claimed
        let mut other = own_words(&x, &p);
        other["kemPkPayee"] = json!(hw(&x.bob.kem_pk[1]));
        other.as_object_mut().unwrap().remove("kemPkTax");
        let out = pool.read(&h, &x.alice, false, &[other]).unwrap();
        for r in &out.paid[0].references {
            assert!(*r == SentReference::Unavailable);
        }
        assert_eq!(out.paid[0].split, [500, 50, 5].map(PoolAmount::Unverified));

        for (who, amount, receiver, kem) in [
            (&x.bob, 500, Receiver::Payee, Some(0)),
            (&x.dave, 50, Receiver::TaxAccount, Some(1)),
            (&x.erin, 5, Receiver::FeePayee, None),
        ] {
            let own = x.w.zether_pool_spend(who.ua, x.chain_uid(), x.token());
            let own = own.unwrap();
            let w = [words(&x, &who.k, &p)];
            let out = pool.read(&own, &who.k, true, &w).unwrap();
            assert!(out.paid.is_empty() && out.credits.is_empty());
            let [c] = out.taxed.as_slice() else {
                panic!("one credit")
            };
            assert_eq!(
                (c.receiver, c.amount),
                (receiver, PoolAmount::Value(amount))
            );
            assert_eq!((c.payee, c.pay_id), (x.bob.ua, p.shown.pay_id));
            match kem {
                Some(i) => {
                    let got = who.kem[i].open_pool_envelope(c).unwrap();
                    assert_eq!(got.unwrap().pay_no, meta().pay_no);
                    assert!(who.kem[1 - i].open_pool_envelope(c).is_err());
                }
                None => assert!(c.envelope.is_none()),
            }
            // without the Zether key the leg is unknown, never the payment's sum
            let before = vectors_key_uses();
            let out = pool.read(&own, &who.k, false, &w).unwrap();
            assert_eq!(out.taxed[0].amount, PoolAmount::Unknown);
            assert_eq!(vectors_key_uses(), before);
            // above the device's bound
            let mut small = w[0].clone();
            small["boundBits"] = json!(2);
            let out = pool.read(&own, &who.k, true, &[small]).unwrap();
            assert_eq!(out.taxed[0].amount, PoolAmount::AboveBound);
        }
    }
}

/// A payer whose own account is the payee: the credit is the leg's own amount with the Zether key and unknown without it, never the
/// spend's `w`, which the payer's line beside it has.
#[test]
fn zpool_tax_recover_payer_as_payee() {
    let mut x = world();
    x.bob = holder(&x.w, "alice");
    let h = spend(&x);
    let l = deposit(&x, &h, 7, false);
    let p = pay(&h, &l, false, &x.read(), &sealed_payment(&x)).unwrap();
    let mut pool = Pool::new(&x, &l, false);
    pool.paid(&p);
    for (with_key, amount) in [(true, PoolAmount::Value(500)), (false, PoolAmount::Unknown)] {
        let w = [own_words(&x, &p)];
        let out = pool.read(&h, &x.alice, with_key, &w).unwrap();
        assert_eq!(out.lines[0].spends[0].w, PoolAmount::Value(555));
        assert_eq!(out.paid[0].split, [500, 50, 5].map(PoolAmount::Unverified));
        let [c] = out.taxed.as_slice() else {
            panic!("one credit")
        };
        assert_eq!((c.receiver, c.amount), (Receiver::Payee, amount));
    }
}

/// A line of every kind: two taxed payments, a public and a hidden withdraw and a ragequit: followed to its end, the details of each
/// payment whose record is given, and none guessed for one whose record is not.
#[test]
fn zpool_tax_recover_mixed_history() {
    let x = world();
    let h = spend(&x);
    let l = deposit(&x, &h, 7, false);
    let mut pool = Pool::new(&x, &l, false);
    let from = TreeState::empty();
    let head = |out: &RecoverOut| {
        let k = out.kept.iter().find(|k| k.mark == POOL_MARK_HEAD);
        k.unwrap().entry.clone()
    };
    let p1 = pay(&h, &l, false, &x.read(), &sealed_payment(&x)).unwrap();
    pool.paid(&p1);
    // 440 left: a public withdraw of 135 at fee 5
    let e = head(&pool.read(&h, &x.alice, false, &[]).unwrap());
    fn kept(entry: &str) -> NoteOpening<'_> {
        NoteOpening::Kept { version: 0, entry }
    }
    let d = domain(&x);
    let withdraw = |leaves: &[Word], index, e: &str, payout, amount| {
        let page = leaves.concat();
        let pages = [&page[..]];
        let args = WithdrawArgs {
            domain: &d,
            creator: false,
            auditor_link: false,
            auditor: None,
            index,
            from: &from,
            pages: &pages,
            path: None,
            opening: kept(e),
            association: None,
            payout,
            recipient: x.bob.ua,
            amount,
            relayer: [0; 32],
            fee: 5,
            valid_until_block: 1_000_000,
            payee: None,
        };
        h.withdraw(keys(), &args, None).unwrap().out
    };
    let public = || WithdrawPayout::Public { leg: 0 };
    let w = withdraw(&pool.leaves, 1, &e, public(), 135);
    pool.spends.push(spend_record(w.nf, 1, 2, 135, 5, [0; 32]));
    pool.leaves.push(w.change_leaf);
    // 300 left: a second payment, of 200 and 20
    let e = head(&pool.read(&h, &x.alice, false, &[]).unwrap());
    let mut p = payment(&x);
    (p.net, p.tax, p.hidden_fee) = (200, 20, None);
    let page = pool.leaves.concat();
    let pages = [&page[..]];
    let a = args(&from, &pages, 2, kept(&e), false);
    let p2 = h
        .pay_with_tax(keys(), &a, &x.read(), &p, &mut KemCache::default(), None)
        .unwrap();
    pool.paid(&p2);
    // 75 left: a hidden withdraw of 20
    let e = head(&pool.read(&h, &x.alice, false, &[]).unwrap());
    let y: [u8; 128] = x.bob.y.clone().try_into().unwrap();
    let hidden = WithdrawPayout::Hidden {
        y_rcpt: &y,
        auditor_copy: false,
    };
    let w = withdraw(&pool.leaves, 3, &e, hidden, 20);
    pool.spends.push(spend_record(w.nf, 3, 4, 0, 5, w.wmemo));
    pool.leaves.push(w.change_leaf);
    // 50 left, taken out by a ragequit of that note
    let e = head(&pool.read(&h, &x.alice, false, &[]).unwrap());
    let nf = withdraw(&pool.leaves, 4, &e, public(), 1).nf;
    pool.spends.push(spend_record(nf, 2, 0, 0, 0, [0; 32]));

    let both = [own_words(&x, &p1), own_words(&x, &p2)];
    for given in 0..=2 {
        let out = pool.read(&h, &x.alice, false, &both[..given]).unwrap();
        let line = &out.lines[0];
        let kinds: Vec<_> = line.spends.iter().map(|s| (s.kind, s.w)).collect();
        assert_eq!(
            kinds,
            [
                (4, PoolAmount::Value(555)),
                (1, PoolAmount::Value(135)),
                (4, PoolAmount::Value(220)),
                (3, PoolAmount::Value(20)),
                (2, PoolAmount::Value(50))
            ]
        );
        assert_eq!(line.end, LineEnd::Ragequit);
        let splits: Vec<_> = out.paid.iter().map(|p| (p.nf, p.split)).collect();
        let want = [
            (p1.out.nf, [500, 50, 5].map(PoolAmount::Unverified)),
            (p2.out.nf, [200, 20, 0].map(PoolAmount::Unverified)),
        ];
        assert_eq!(splits, want[..given]);
    }
    assert!(
        pool.read(&h, &x.alice, false, &both).unwrap().paid[1].references
            == [SentReference::NoEnvelope, SentReference::NoEnvelope]
    );
}

/// One copy per leg under the auditor key of the record's epoch, no key used for a payment without them or for another auditor's.
#[test]
fn zpool_tax_auditor_reads_every_leg() {
    let x = world();
    let h = spend(&x);
    let l = deposit(&x, &h, 7, false);
    let mut r = x.read();
    r.auditor = Some(ZetherAuditorRead::Optional(AuditorKey {
        ua: x.auditor.ua,
        y: &x.auditor.y,
    }));
    let from = TreeState::empty();
    let pages = [&l.leaf[..]];
    let mut a = args(&from, &pages, 0, own(&l), false);
    a.auditor_epoch = 0;
    let mut p = payment(&x);
    let mut of = |audited| {
        p.audited = audited;
        h.pay_with_tax(keys(), &a, &r, &p, &mut KemCache::default(), None)
            .unwrap()
    };
    let ask = |k: &ZetherKey, p: &PoolTaxPayment| {
        let mut v = words(&x, k, p);
        v["modes"] = x.rows["modes"].clone();
        v["auditorKeyWords"] = x.rows["auditorKeyWords"].clone();
        v
    };
    let on = of(true);
    let got = x
        .auditor
        .k
        .pool_taxed_copies(&ask(&x.auditor.k, &on))
        .unwrap();
    assert_eq!((got.nf, got.key_epoch), (on.out.nf, 0));
    assert_eq!(
        got.legs,
        [(x.bob.ua, 500), (x.dave.ua, 50), (x.erin.ua, 5)].map(|(u, a)| (u, LinkCredit::Value(a)))
    );
    // a table the device has no memory for: the copies were not read, the record is not refused
    let mut large = ask(&x.auditor.k, &on);
    large["tableBits"] = json!(19);
    zether_prover::elgamal::set_mem_available(Some(0));
    let fault = x.auditor.k.pool_taxed_copies(&large).err();
    zether_prover::elgamal::set_mem_available(None);
    assert_eq!(fault, Some(Error::InternalFault));
    let before = vectors_key_uses();
    let off = of(false);
    let got = x
        .auditor
        .k
        .pool_taxed_copies(&ask(&x.auditor.k, &off))
        .unwrap();
    assert!(got.legs.iter().all(|l| l.1 == LinkCredit::Absent));
    assert_eq!(got.legs.len(), 3);
    assert_eq!(
        x.bob.k.pool_taxed_copies(&ask(&x.bob.k, &on)).err(),
        Some(Error::Argument)
    );
    let mut later = ask(&x.auditor.k, &on);
    let w = h_word(&later["creditWords"][0]["word"]);
    later["creditWords"][0]["word"] = json!(hw(&epoch(w, 9)));
    assert_eq!(
        x.auditor.k.pool_taxed_copies(&later).err(),
        Some(Error::Argument)
    );
    assert_eq!(vectors_key_uses(), before);
}
fn h_word(v: &Value) -> Word {
    h(v).try_into().unwrap()
}
fn epoch(mut w: Word, e: u8) -> Word {
    w[11] = e;
    w
}

/// ARCH-POS-0013: words that are not this payment's, and record bytes without their words, are one refusal and no key is used.
#[test]
fn zpool_tax_words_refused() {
    let x = world();
    let sp = spend(&x);
    let l = deposit(&x, &sp, 7, false);
    let p = pay(&sp, &l, false, &x.read(), &sealed_payment(&x)).unwrap();
    let mut pool = Pool::new(&x, &l, false);
    pool.paid(&p);
    let own = x.w.zether_pool_spend(x.bob.ua, x.chain_uid(), x.token());
    let own = own.unwrap();
    let good = words(&x, &x.bob.k, &p);
    assert!(pool
        .read(&own, &x.bob.k, true, std::slice::from_ref(&good))
        .is_ok());
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut v = good.clone();
        f(&mut v);
        v
    };
    let word_of = |v: &mut Value, k: &str, i: usize, at: usize| {
        let mut w = h_word(&v[k][i]["word"]);
        w[at] ^= 1;
        v[k][i]["word"] = json!(hw(&w));
    };
    let before = vectors_key_uses();
    let bad: Vec<(&str, Value)> = vec![
        (
            "another nullifier",
            edit(&|v| v["nf"] = json!(hw(&[9; 32]))),
        ),
        // class 1 with its lowest bit off is class 0
        ("the class", edit(&|v| word_of(v, "taxWords", 0, 31))),
        ("the fee flag", edit(&|v| word_of(v, "taxWords", 0, 30))),
        ("the payee", edit(&|v| word_of(v, "taxWords", 1, 5))),
        ("the fee payee", edit(&|v| word_of(v, "taxWords", 3, 5))),
        (
            "a slot",
            edit(&|v| v["taxWords"][4]["slot"] = json!(hw(&[1; 32]))),
        ),
        ("the memo's head", edit(&|v| word_of(v, "taxWords", 5, 0))),
        ("the pointer", edit(&|v| word_of(v, "creditWords", 0, 20))),
        (
            "a leg left out",
            edit(&|v| {
                let b = h(&v["blob"]["code"]);
                v["blob"]["code"] = json!(hw(&b[..b.len() - 640]));
            }),
        ),
        (
            "no words",
            edit(&|v| {
                v.as_object_mut().unwrap().remove("creditWords");
            }),
        ),
        (
            "a ciphertext of the caller's",
            edit(&|v| v["ct"] = json!({"c": hw(&[1; 128])})),
        ),
        (
            "no envelope blob",
            edit(&|v| v["envelopeBlob"] = Value::Null),
        ),
    ];
    for (what, v) in bad {
        let got = pool.read(&own, &x.bob.k, true, &[v]).err();
        assert_eq!(got, Some(Error::Argument), "{what}");
    }
    // the record of a kind-4 spend read as a kind-3 credit
    let mut three = Pool::new(&x, &l, false);
    three.paid(&p);
    three.spends[0].record[31] = 3;
    let got = three.read(&own, &x.bob.k, true, &[good]).err();
    assert_eq!(got, Some(Error::Argument));
    assert_eq!(vectors_key_uses(), before);
}

/// A recovery takes at most `POOL_RUN_WORDS` transfers and as many credits, counted before any is parsed, at this entry as at the
/// command's.
#[test]
fn zpool_tax_recover_counts_the_words() {
    let x = world();
    let h = spend(&x);
    let l = deposit(&x, &h, 7, false);
    let p = pay(&h, &l, false, &x.read(), &payment(&x)).unwrap();
    let mut pool = Pool::new(&x, &l, false);
    pool.paid(&p);
    let sent = landed(&x, &x.pay(&x.read(), &payment(&x)).unwrap());
    let mut transfer = sent_words(&x, &sent, [None, None]);
    transfer.as_object_mut().unwrap().remove("taxWords");
    let y = x.alice.y();
    let read = |transfers: usize, credits: usize| {
        let (t, c) = (
            vec![transfer.clone(); transfers],
            vec![own_words(&x, &p); credits],
        );
        let input = RecoverInput {
            transfers: &t,
            ..pool.input(&c, &y)
        };
        h.pool_recover(&input, None).err()
    };
    assert_eq!(read(16, 16), None);
    assert_eq!(read(17, 0), Some(Error::Argument), "transfers");
    assert_eq!(read(0, 17), Some(Error::Argument), "credits");
}

/// A fault of the device ends a recovery and an auditor's read: a record that was not read is neither `unknown` nor refused. A table
/// size no table has is the call's own.
#[test]
fn zpool_tax_device_fault_is_no_answer() {
    use zether_prover::elgamal::set_mem_available;
    let x = world();
    let h = spend(&x);
    let l = deposit(&x, &h, 7, false);
    let p = pay(&h, &l, false, &x.read(), &payment(&x)).unwrap();
    let mut pool = Pool::new(&x, &l, false);
    pool.paid(&p);
    let own = x.w.zether_pool_spend(x.bob.ua, x.chain_uid(), x.token());
    let own = own.unwrap();
    let sent = landed(&x, &x.pay(&x.read(), &payment(&x)).unwrap());
    let mut transfer = sent_words(&x, &sent, [None, None]);
    transfer.as_object_mut().unwrap().remove("taxWords");
    let y = x.alice.y();
    let with = |v: &Value, table: u32| {
        let mut v = v.clone();
        v["tableBits"] = json!(table);
        [v]
    };
    let credit = |table| {
        let w = with(&words(&x, &x.bob.k, &p), table);
        pool.read(&own, &x.bob.k, true, &w).err()
    };
    let transferred = |table| {
        let t = with(&transfer, table);
        let input = RecoverInput {
            transfers: &t,
            ..pool.input(&[], &y)
        };
        h.pool_recover(&input, None).err()
    };
    // a size no test of this process holds in memory
    set_mem_available(Some(0));
    let got = credit(19);
    set_mem_available(None);
    assert_eq!(got, Some(Error::InternalFault), "no memory");
    let before = vectors_key_uses();
    assert_eq!(credit(99), Some(Error::Argument), "no such table");
    assert_eq!(transferred(99), Some(Error::Argument), "nor for a transfer");
    assert_eq!(vectors_key_uses(), before);
    assert_eq!((credit(18), transferred(18)), (None, None), "control");
}
