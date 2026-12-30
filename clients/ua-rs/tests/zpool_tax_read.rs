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
    plus(scaas_ua::keccak256(&[&nf[..], &base].concat()), inner)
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
    // the versions of the fee floors 1 (0 without a fee leg), of the least amounts 2, of the terms 3 (PFS-0011)
    t[4..10].copy_from_slice(&[0, flags & 1, 0, 2, 0, 3]);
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
    for n in ["entrySecondAuditor", "entrySecondAuditorMeta"] {
        v[n] = json!(hw(&[0; 32]));
    }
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
        second: None,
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
            assert_eq!(c.versions, [3, 2, 1], "the landing's words, by number");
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
    assert_eq!(vectors_key_uses(), before, "a refusal used a key");
    // PFS-0011, PFS-0017: no fee leg, no version of the fee floors; and the balance payment's flag 16 is none of the pool's
    let mut bare = sealed_payment(&x);
    bare.hidden_fee = None;
    let bare = pay(&sp, &l, false, &x.read(), &bare).unwrap();
    let mut one = Pool::new(&x, &l, false);
    one.paid(&bare);
    let good_bare = words(&x, &x.bob.k, &bare);
    let out = one.read(&own, &x.bob.k, true, std::slice::from_ref(&good_bare));
    assert_eq!(out.unwrap().taxed[0].versions, [3, 2, 0]);
    let before = vectors_key_uses();
    for (what, at, by) in [("the floors' version", 5, 1), ("flag 16", 30, 16)] {
        let mut v = good_bare.clone();
        let mut w = h_word(&v["taxWords"][0]["word"]);
        w[at] ^= by;
        v["taxWords"][0]["word"] = json!(hw(&w));
        let got = one.read(&own, &x.bob.k, true, &[v]).err();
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

/// `{fields}` of `v`, an object of its own.
fn part(v: &Value, fields: &[&str]) -> Value {
    let o = fields.iter().filter_map(|k| Some((*k, v.get(k)?.clone())));
    o.collect::<std::collections::BTreeMap<_, _>>()
        .into_iter()
        .collect()
}
/// The request of `k`'s credit `seq` whose index names the spend `s`, `spend` the words its kind leads to.
fn payout(x: &World, k: &ZetherKey, seq: u64, s: &PoolSpendRecord, spend: Option<Value>) -> Value {
    let zero = [0u8; 32];
    let none: Vec<Value> = (0..3).map(|i| word(slot_at(&s.nf, 18, i), &zero)).collect();
    let mut v = credit_words(x, k, seq, &json!({"entryRef": hw(&s.nf), "taxWords": none}));
    v["nullifierWords"] = spend_word(&s.nf, &s.record);
    if let Some(w) = spend {
        v["spend"] = w;
    }
    v
}

/// PFS-0007: a receiver's one walk finds the pool's payouts by the nullifier its index holds: a public amount, a hidden one, its
/// leg of a taxed payment, and its own ragequit with the deposit it was of. The key is used for a hidden amount alone, and
/// a word that has a record of the token beside the spend's is told, never read as either.
#[test]
fn zpool_credits_from_the_index() {
    use zether_prover::curve::{decode_point, encode_point, Bls12381, Fr};
    use zether_prover::pool::{label, DepositSource};
    let x = world();
    let sp = spend(&x);
    let l = deposit(&x, &sp, 7, false);
    let p = pay(&sp, &l, false, &x.read(), &sealed_payment(&x)).unwrap();
    let bob = &x.bob.k;
    let credit = |k: &ZetherKey, v: &Value| {
        let seq = v["pendingSeq"].as_u64().unwrap();
        let r = k.read_credits(seq - 1, &[v.to_string().into_bytes()]);
        r.unwrap().remove(0)
    };
    let uses = |v: &Value| {
        let before = vectors_key_uses();
        let c = credit(bob, v);
        (c, vectors_key_uses() - before)
    };
    // the taxed payment, each receiver its own leg
    let four = spend_record(p.out.nf, 4, 1, 0, p.statement.fee, p.out.wmemo);
    let fields = ["creditWords", "blob", "taxWords", "envelopeBlob"];
    let mut amounts = Vec::new();
    for h in [&x.bob, &x.dave] {
        let v = payout(
            &x,
            &h.k,
            5,
            &four,
            Some(part(&words(&x, &h.k, &p), &fields)),
        );
        let Ok(ZetherCredit::PoolTaxed(c)) = credit(&h.k, &v) else {
            panic!("the taxed payment")
        };
        assert_eq!(
            (c.nf, c.payee, c.tax_account),
            (p.out.nf, x.bob.ua, x.dave.ua)
        );
        amounts.push((c.receiver, c.amount));
    }
    let q = sealed_payment(&x);
    assert!(
        amounts
            == [
                (Receiver::Payee, PoolAmount::Value(q.net as u64)),
                (Receiver::TaxAccount, PoolAmount::Value(q.tax as u64)),
            ]
    );
    // a public amount
    let nf = [0x31; 32];
    let one = payout(&x, bob, 6, &spend_record(nf, 1, 9, 77, 3, [0; 32]), None);
    let (c, n) = uses(&one);
    assert!(
        c == Ok(ZetherCredit::PoolPublic {
            nullifier: nf,
            amount: 77
        })
    );
    assert_eq!(n, 0);
    // a hidden one, behind its pointer
    let nf = [0x33; 32];
    let y = decode_point::<Bls12381>(&x.bob.y).unwrap();
    let ct = zether_prover::elgamal::encrypt(&y, 41, &Fr::<Bls12381>::from(5u64)).unwrap();
    let o = zether_prover::curve::G::<Bls12381>::default();
    let record: Vec<u8> = [&y, &ct.c, &ct.d, &o, &o]
        .iter()
        .flat_map(|p| encode_point(p))
        .collect();
    let mut w = [0u8; 32];
    w[12..].fill(0xC3);
    let words3 = json!({
        "creditWords": [word(slot(&nf, 170, 0), &w), word(slot(&nf, 170, 1), &[0; 32])],
        "blob": blob(&[0xC3; 20], &record),
    });
    let hidden = payout(
        &x,
        bob,
        7,
        &spend_record(nf, 3, 9, 0, 3, [0; 32]),
        Some(words3),
    );
    let (c, n) = uses(&hidden);
    assert!(
        c == Ok(ZetherCredit::PoolHidden {
            nullifier: nf,
            amount: 41,
            second: None,
        })
    );
    assert_eq!(n, 1);
    // bob's own hidden deposit, the pool's third, back to it
    let nf = [0x32; 32];
    let lab = label(
        &x.chain_uid(),
        &x.token(),
        &x.bob.ua,
        DepositSource::Hidden,
        4,
    );
    let mut list = POOL_ROOT;
    list[31] += 73;
    let at = plus(scaas_ua::keccak256(&list), 2);
    let mut w2 = [0u8; 32];
    (w2[31], w2[27], w2[23], w2[21]) = (8, 2, 1, 4);
    let mut s = spend_record(nf, 2, 0, 600, 0, [0; 32]);
    s.record[10] = 2;
    let words2 = json!({
        "labelWords": [word(at, &lab)],
        "depositWords": [word(slot(&lab, 72, 0), &x.bob.ua), word(slot(&lab, 72, 1), &[7; 32]), word(slot(&lab, 72, 2), &w2)],
    });
    let back = payout(&x, bob, 8, &s, Some(words2));
    let (c, n) = uses(&back);
    let want = ZetherCredit::PoolRagequit {
        nullifier: nf,
        amount: 600,
        deposit_index: 2,
        label: lab,
    };
    assert!(c == Ok(want));
    assert_eq!(n, 0);

    let before = vectors_key_uses();
    let bad = |what: &str, k: &ZetherKey, v: Value| {
        assert_eq!(credit(k, &v).err(), Some(Error::Argument), "{what}");
    };
    let with = |v: &Value, p: &str, to: Value| {
        let mut v = v.clone();
        *v.pointer_mut(p).unwrap() = to;
        v
    };
    let record = |v: &Value, at: usize, to: u8| {
        let mut w = h_word(&v["nullifierWords"][0]["word"]);
        w[at] = to;
        with(v, "/nullifierWords/0/word", json!(hw(&w)))
    };
    bad("a public amount's words", bob, {
        let mut v = one.clone();
        v["spend"] = hidden["spend"].clone();
        v
    });
    bad("a kind past the last", bob, record(&one, 31, 5));
    bad("a deposit's index of a withdraw", bob, record(&one, 10, 1));
    bad("a high bit", bob, record(&one, 0, 1));
    bad("a ragequit's change", bob, record(&back, 30, 1));
    bad("another deposit", bob, record(&back, 10, 3));
    bad("an amount of a hidden one", bob, record(&hidden, 26, 1));
    bad("no words", bob, with(&hidden, "/spend", Value::Null));
    let mut own = spend_record([0x32; 32], 2, 0, 600, 0, [0; 32]);
    own.record[10] = 2;
    let not_mine = payout(&x, &x.dave.k, 8, &own, Some(back["spend"].clone()));
    bad("another's deposit", &x.dave.k, not_mine);
    let theirs = payout(
        &x,
        &x.auditor.k,
        5,
        &four,
        Some(part(&words(&x, &x.auditor.k, &p), &fields)),
    );
    bad("no leg", &x.auditor.k, theirs);
    // both records; and a word that no record of either holds
    let sender = json!(hw(&x.alice.ua()));
    let both = with(&one, "/taxWords/1/word", sender);
    let neither = record(&one, 31, 0);
    for (v, both) in [(both, true), (neither, false)] {
        let word = [0x31; 32];
        assert!(credit(bob, &v) == Ok(ZetherCredit::Unresolved { word, both }));
    }
    assert_eq!(vectors_key_uses(), before);
}
