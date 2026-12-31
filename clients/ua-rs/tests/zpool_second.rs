// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The payments from the pool with a second auditor (SAU-0013, SAU-0014, SAU-0033, SAU-0039): the statements of the pinned rows, both
//! payments built, held to the pool crate's verifier and to their own statements, and read back by C, the payee, the tax account and
//! the payer's recovery (spend kinds 5 and 6). UNAUDITED.
#[path = "support/second.rs"]
mod second;
#[path = "support/zpool_tax.rs"]
mod zpool_tax;
#[path = "support/ztax.rs"]
mod ztax;
use scaas_ua::facade::tax_read::*;
use scaas_ua::facade::zether::{vectors_key_uses, ZetherKey};
use scaas_ua::facade::zether_pool::cmd::PoolHandles;
use scaas_ua::facade::zether_pool::tree::TreeState;
use scaas_ua::facade::zether_pool::typed::{
    pay_with_tax_second_auditor, withdraw_hidden_second_auditor, PoolDomain,
};
use scaas_ua::facade::zether_second::*;
use scaas_ua::facade::zether_tax::*;
use scaas_ua::wallet::entries::unsigned_entry;
use scaas_ua::wallet::{
    Error, LineEnd, PoolAmount, PoolDepositRecord, PoolPages, PoolSpendRecord,
    PoolTaxSecondPayment, RecoverInput, RecoverOut, Result, SecondWithdrawal, WithdrawArgs,
    WithdrawAuditor, WithdrawPayout, WithdrawSecondAuditor, ZetherPoolSpend,
};
use second::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use zether_pool::plonk::VerifyingKey;
use zether_pool::sigma::{verify_withdraw_second_bytes, SecondAuditorBytes, SecondWithdrawBytes};
use zether_pool::tax_bytes::{
    verify_tax_withdraw_second_bytes, TaxSecondBytes, TaxWithdrawSecondBytes,
};
use zether_prover::curve::{decode_point, Bls12381};
use zether_prover::schnorr::{verify_second_opening, SecondEntry};
use zether_prover::state::POOL_ROOT;
use zpool_tax::*;
use ztax::*;

const PAY_ID: Word = [0x77; 32];
const RELAYER: Word = [0x4E; 32];

fn vk(id: u8) -> VerifyingKey {
    static VK: OnceLock<Mutex<BTreeMap<u8, VerifyingKey>>> = OnceLock::new();
    let mut m = VK.get_or_init(Default::default).lock().unwrap();
    let vk = m.entry(id).or_insert_with(|| {
        let s = zether_pool::setup::Powers::test_insecure(16_387, 2, zether_pool::kat::SRS_SEED);
        let k = zether_pool::keys::preprocess_id(&s.srs().unwrap(), id);
        k.unwrap().1
    });
    vk.clone()
}
fn auditor(h: &Holder) -> AuditorKey<'_> {
    AuditorKey { ua: h.ua, y: &h.y }
}
fn slot(nf: &Word, at: u8, inner: u8) -> Word {
    let mut base = POOL_ROOT;
    base[31] += at;
    plus(scaas_ua::keccak256(&[&nf[..], &base].concat()), inner)
}
fn bytes(v: &Value) -> Vec<u8> {
    v.to_string().into_bytes()
}
fn uses<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = vectors_key_uses();
    let out = f();
    (out, vectors_key_uses() - before)
}

/// `args` of an entry by its names, as the statement's builder takes them: no proof and no `chainUid`.
fn statement_fields(args: &Value, struct_name: &str, link_on: bool) -> Value {
    let mut f = args.clone();
    let m = f.as_object_mut().unwrap();
    for k in ["sigma", "rangeProofs", "proof"] {
        m.remove(k);
    }
    m.insert("linkOn".into(), json!(link_on));
    let s = m[struct_name].as_object_mut().unwrap();
    s.remove("chainUid");
    f
}

/// SAU-0033: digest and `ctx` of every pinned row of the hidden-amount withdraw, whose relayer is another UA than the payee: the
/// relayer, C, the reference and C's copy are in it.
#[test]
fn second_hidden_statement_of_the_rows() {
    let f = read("../smartcontracts/vectors/zether-pool/aud2-hidden-entries.json");
    let rows = f["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 10);
    let g = |v: &Value| {
        let b = h(v);
        let at = |i: usize| hw(&b[32 * i..32 * (i + 1)]);
        json!({"x0": at(0), "x1": at(1), "y0": at(2), "y1": at(3)})
    };
    let zero = json!(hw(&[0; 128]));
    for r in rows {
        let name = r["name"].as_str().unwrap();
        let d = PoolDomain {
            contract: h(&r["token"]).try_into().unwrap(),
            chain_id: 31337,
            chain_uid: h(&r["w"]["chainUid"]).try_into().unwrap(),
        };
        let mut w = r["w"].clone();
        w.as_object_mut().unwrap().remove("chainUid");
        for k in ["fee", "validUntilBlock"] {
            w[k] = json!(w[k].to_string());
        }
        let l = |k: &str| r.get("link").map_or(g(&zero), |l| g(&l[k]));
        let pok = json!({"a": g(&zero), "zV": "0", "zR0": "0", "zR1": "0"});
        let (s, c) = (&r["second"], &r["credit"]);
        let f = json!({"w": w,
            "credit": {"cW": g(&c["cW"]), "dW": g(&c["dW"]), "cWa": g(&c["cWa"]), "dWa": g(&c["dWa"]), "cCpW": g(&c["cCpW"])},
            "a": {"secondAuditorUA": s["secondAuditorUA"], "payId": s["payId"], "cWa2": g(&s["cWa2"]), "a6": g(&s["a6"])},
            "delivery": {"kemScheme": "0", "kemCt": "0x", "sealedNote": "0x", "creatorMemo": "0x"},
            "link": {"cA": l("cA"), "dA": l("dA"), "cCp": l("cCp"), "a1": l("a1"), "a2": l("a2"), "a3": l("a3"),
                "zL": "0", "zT": "0", "zR0": "0", "zR1": "0", "pok": pok},
            "linkOn": r.get("link").is_some()});
        let t = withdraw_hidden_second_auditor(&d, &f).unwrap();
        let digest = |f: &Value| {
            let t = withdraw_hidden_second_auditor(&d, f).unwrap();
            hw(&t.statement.unwrap().digest().unwrap())
        };
        assert_eq!(digest(&f), r["digest"].as_str().unwrap(), "{name}");
        assert_eq!(hw(&t.ctx.unwrap()), r["ctx"].as_str().unwrap(), "{name}");
        assert_ne!(h(&r["w"]["relayer"]), [0; 32]);
        for path in ["/w/relayer", "/a/secondAuditorUA", "/a/payId", "/a/cWa2/y1"] {
            assert_ne!(digest(&flipped(&f, path)), digest(&f), "{name}: {path}");
        }
        // C's part of the Σ is in no digest, and no field goes unnamed
        assert_eq!(digest(&flipped(&f, "/a/a6/y1")), digest(&f), "{name}");
        let more = with(&f, &json!({"proof": "0x"}));
        assert!(withdraw_hidden_second_auditor(&d, &more).is_err());
    }
}

/// SAU-0033: digest and `ctx` of every pinned row of the taxed payment, whose `args` are the built entry's first ones (`p`, `credit`,
/// `sigma`, `link`, every field static).
#[test]
fn second_tax_statement_of_the_rows() {
    let f = read("../smartcontracts/vectors/zether-pool/aud2-tax-entries.json");
    let calls = read("../smartcontracts/vectors/zether-pool/aud2-tax-fixture.json");
    let rows = f["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 11);
    let zero = [0u8; 128];
    let g = |b: &[u8]| {
        let at = |i: usize| hw(&b[32 * i..32 * (i + 1)]);
        json!({"x0": at(0), "x1": at(1), "y0": at(2), "y1": at(3)})
    };
    // the fixture's own delivery (`PoolWithdrawFixture._delivery`), on the rows that have one
    let fill = |n: usize, b: u8| hw(&(0..n).map(|i| b.wrapping_add(i as u8)).collect::<Vec<_>>());
    let (mut linked, mut delivered) = (0, 0);
    for r in rows {
        let name = r["name"].as_str().unwrap();
        let args = h(&r["args"]);
        let (words, points) = args.split_at(23 * 32);
        let word_at = |i: usize| &words[32 * i..32 * (i + 1)];
        let point_at = |i: usize| &points[128 * i..128 * (i + 1)];
        let mut p = json!({});
        let fields = [
            "root",
            "aspRoot",
            "nullifier",
            "changeLeaf",
            "wMemo",
            "relayer",
            "fee",
            "validUntilBlock",
            "payee",
            "taxAccount",
            "feePayee",
            "taxRateLo",
            "taxFloor",
            "taxRateHi",
            "taxCap",
            "minAmt",
            "feeRateLo",
            "feeFloor",
            "payId",
            "kemVersionPayee",
            "kemVersionTax",
            "taxClass",
        ];
        for (i, k) in fields.iter().enumerate() {
            let w = word_at(i + 1);
            let uint = matches!(*k, "fee" | "validUntilBlock" | "minAmt" | "taxClass")
                || ["Rate", "Floor", "Cap", "kemVersion"]
                    .iter()
                    .any(|x| k.contains(x));
            p[*k] = if uint {
                assert_eq!(w[..16], [0; 16], "{name}: {k}");
                json!(u128::from_be_bytes(w[16..].try_into().unwrap()).to_string())
            } else {
                json!(hw(w))
            };
        }
        let leg = |i: usize| json!({"c": g(point_at(i)), "cA": g(point_at(i + 1)), "dA": g(point_at(i + 2)), "v": g(point_at(i + 3))});
        // after `sigma`'s 75 words
        let link_at = |i: usize| &points[(14 * 4 + 75) * 32 + 128 * i..][..128];
        let on = link_at(2) != zero;
        linked += usize::from(on);
        let call = calls["rows"].as_array().unwrap().iter();
        let call = call.clone().find(|c| c["name"] == r["name"]).unwrap();
        let delivery = if h(&call["deliveryHash"]) == [0; 32] {
            json!({"kemScheme": "0", "kemCt": "0x", "sealedNote": "0x", "creatorMemo": "0x"})
        } else {
            delivered += 1;
            json!({"kemScheme": "1", "kemCt": fill(1600, 0x6b), "sealedNote": fill(93, 0x5e), "creatorMemo": fill(49, 0xc4)})
        };
        let pok = json!({"a": g(&zero), "zV": "0", "zR0": "0", "zR1": "0"});
        let d = PoolDomain {
            contract: h(&r["token"]).try_into().unwrap(),
            chain_id: 31337,
            chain_uid: word_at(0).try_into().unwrap(),
        };
        let s = &r["second"];
        let f = json!({"p": p,
            "credit": {"dW": g(point_at(0)), "cCpW": g(point_at(1)), "net": leg(2), "tax": leg(6), "relayFee": leg(10)},
            "a": {"secondAuditorUA": s["secondAuditorUA"], "cA2": g(&h(&s["cA2"])), "a7": g(&h(&s["a7"])),
                "envelopePayee": r["envelopePayee"], "envelopeTax": r["envelopeTax"], "splitMemo": r["splitMemo"]},
            "delivery": delivery,
            "link": {"cA": g(link_at(0)), "dA": g(link_at(1)), "cCp": g(link_at(2)), "a1": g(&zero), "a2": g(&zero), "a3": g(&zero),
                "zL": "0", "zT": "0", "zR0": "0", "zR1": "0", "pok": pok},
            "linkOn": on});
        let of = |f: &Value| pay_with_tax_second_auditor(&d, f).unwrap();
        let digest = |f: &Value| hw(&of(f).statement.unwrap().digest().unwrap());
        assert_eq!(digest(&f), r["digest"].as_str().unwrap(), "{name}");
        assert_eq!(
            hw(&of(&f).ctx.unwrap()),
            r["ctx"].as_str().unwrap(),
            "{name}"
        );
        for path in [
            "/p/relayer",
            "/p/payId",
            "/a/secondAuditorUA",
            "/a/cA2/y1",
            "/a/splitMemo",
        ] {
            assert_ne!(digest(&flipped(&f, path)), digest(&f), "{name}: {path}");
        }
        assert_eq!(digest(&flipped(&f, "/a/a7/y1")), digest(&f), "{name}");
    }
    // every branch of the statement is on some row
    assert!(
        linked > 0 && linked < rows.len() && delivered > 0,
        "{linked} {delivered}"
    );
}

/// The spend record of `kind` whose change is at `ci`.
fn spend_record(nf: Word, kind: u8, ci: u32, fee: u64, w_memo: Word) -> PoolSpendRecord {
    let mut r = [0u8; 32];
    r[31] = kind;
    r[27..31].copy_from_slice(&ci.to_be_bytes());
    r[11..19].copy_from_slice(&fee.to_be_bytes());
    PoolSpendRecord {
        nf,
        record: r,
        w_memo,
        second: None,
    }
}
fn recover(
    x: &World,
    h: &ZetherPoolSpend,
    k: &ZetherKey,
    l: &Landed,
    change: Word,
    s: &PoolSpendRecord,
    credits: &[Value],
) -> Result<RecoverOut> {
    let mut reference = [0u8; 32];
    reference[..8].copy_from_slice(&V.to_be_bytes());
    reference[8..24].copy_from_slice(&l.salt);
    let deposits = [PoolDepositRecord {
        label: l.label,
        depositor: x.alice.ua(),
        reference,
        leaf_index: 0,
        source: 2,
    }];
    let (leaves, y) = ([l.leaf, change], k.y());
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
        deposits: &deposits,
        spends: std::slice::from_ref(s),
        public_nonce_first: 0,
        public_nonces: 8,
        transfers: &[],
        credits,
        zether_y: Some(&y),
        versions: &[1],
        entries: &[],
    };
    h.pool_recover(&input, Some(k))
}
/// A receiver's credit 4 by the token's index, the spend's own words beside it.
fn payout(x: &World, k: &ZetherKey, s: &PoolSpendRecord, two: &Value, spend: Value) -> Value {
    let none: Vec<Value> = (0..3)
        .map(|i| word(&slot_at(&s.nf, 18, i), &[0; 32]))
        .collect();
    let mut land = with(two, &json!({"entryRef": hw(&s.nf), "taxWords": none}));
    land["spend"] = spend;
    let mut v = credit_words(x, k, 4, &land);
    v["nullifierWords"] = spend_word(&s.nf, &s.record);
    v
}
fn c_words(x: &World, c: &ZetherKey, nf: &Word, land: &Value) -> Value {
    let mut v = with(&x.location(c), land);
    v["entryRef"] = json!(hw(nf));
    v["listWords"] = list_words(&c.ua(), nf);
    (v["tableBits"], v["boundBits"]) = (json!(18), json!(20));
    v
}
fn refused(k: &ZetherKey, v: &Value) {
    assert_eq!(refusals(v).len(), 11, "every change is on this request");
    let without = |k: &str| {
        let mut v = v.clone();
        v.as_object_mut().unwrap().remove(k).unwrap();
        v
    };
    let unnamed = [
        ("no chain named", without("chainUid")),
        ("no token named", without("token")),
    ];
    let good = k.read_second_auditor(&bytes(v)).unwrap();
    for (what, bad) in refusals(v).into_iter().chain(unnamed) {
        let b = bytes(&bad);
        let (r, n) = uses(|| (k.read_second_auditor(&b), check_second_auditor(&k.y(), &b)));
        // SAU-0077: a payout's reference is its nullifier, which names no token: the words of one token read under another's name, and
        // the answer says whose word the location is
        if let "another token" | "another chain" = what {
            let (read, member) = (r.0.unwrap(), r.1.unwrap());
            let at = |v: &Value, k: &str| h(&v[k]);
            let given = (at(&bad, "chainUid"), at(&bad, "token"));
            assert_eq!((read.chain_uid.to_vec(), read.token.to_vec()), given);
            assert_ne!((read.chain_uid, read.token), (good.chain_uid, good.token));
            assert_eq!(read.legs, good.legs, "{what}");
            assert!(read.location_as_given, "{what}: whose word it is");
            // a member learns the location, the entry and its copies, and no amount: every field by its name
            let SecondChecked {
                chain_uid,
                token,
                location_as_given,
                entry_ref,
                landed_block: _,
                payer: None,
                pay_id: _,
                copies,
            } = member
            else {
                panic!("a payout names no payer")
            };
            assert_eq!((chain_uid.to_vec(), token.to_vec()), given);
            assert!(location_as_given, "{what}: whose word it is");
            assert_eq!(entry_ref, good.entry_ref);
            let [SecondCopy { payee: _, c, d }] = copies.as_slice() else {
                panic!("one copy")
            };
            // what C proves to another binds the location: made under one name it proves nothing under the other
            let opened = |v: &Value| {
                let one = with(v, &json!({"index": 0}));
                k.disclose_second_auditor(&bytes(&one)).unwrap()
            };
            let holds = |chain_uid, token, o: &SecondAuditorDisclosure| {
                let e = SecondEntry::<Bls12381> {
                    chain_id: 31337,
                    chain_uid,
                    token,
                    entry_ref: o.entry_ref,
                    index: o.index,
                    c_aud2: decode_point(c).unwrap(),
                    d_aud: decode_point(d).unwrap(),
                    second_auditor: k.ua(),
                };
                verify_second_opening(&e, o.amount, &o.opening).is_ok()
            };
            let (real, other) = (opened(v), opened(&bad));
            assert_eq!(
                (other.chain_uid, other.token, other.location_as_given),
                (chain_uid, token, true),
                "{what}: whose word the opening's is"
            );
            assert!(holds(good.chain_uid, good.token, &real), "the control");
            assert!(!holds(chain_uid, token, &real), "{what}");
            assert!(!holds(good.chain_uid, good.token, &other), "{what}");
            continue;
        }
        assert_eq!(r.0.err(), Some(Error::Argument), "{what}");
        assert_eq!(r.1.err(), Some(Error::Argument), "{what}");
        assert_eq!(n, 0, "{what}: the key unused");
    }
}

fn withdraw<'a>(
    d: &'a PoolDomain,
    from: &'a TreeState,
    pages: &'a [&'a [u8]],
    l: &Landed,
    bob: &'a Holder,
    y_rcpt: &'a [u8; 128],
    key: &'a [u8; 128],
) -> WithdrawArgs<'a> {
    WithdrawArgs {
        domain: d,
        creator: false,
        auditor_link: false,
        auditor: Some(WithdrawAuditor {
            key,
            epoch: 3,
            full: false,
        }),
        index: 0,
        from,
        pages,
        path: None,
        opening: own(l),
        association: None,
        payout: WithdrawPayout::Hidden {
            y_rcpt,
            auditor_copy: true,
        },
        recipient: bob.ua,
        amount: 600,
        relayer: RELAYER,
        fee: 5,
        valid_until_block: 1_000_000,
        payee: None,
    }
}

/// The hidden-amount withdraw with C, with the state's copy and without: verified, its statement rebuilt from the entry's own
/// arguments, and read from the words of kind 5 by C, the payee and the payer's recovery.
#[test]
fn second_withdraw_built_and_read() {
    let x = world();
    let (c, h) = (holder(&x.w, "carol"), spend(&x));
    let l = deposit(&x, &h, 7, false);
    let (d, from, page) = (domain(&x), TreeState::empty(), l.leaf);
    let pages = [&page[..]];
    let y: [u8; 128] = x.bob.y.clone().try_into().unwrap();
    let y_a: [u8; 128] = x.auditor.y.clone().try_into().unwrap();
    let to_c = WithdrawSecondAuditor {
        auditor: auditor(&c),
        pay_id: PAY_ID,
    };
    for copy in [true, false] {
        let mut a = withdraw(&d, &from, &pages, &l, &x.bob, &y, &y_a);
        a.payout = WithdrawPayout::Hidden {
            y_rcpt: &y,
            auditor_copy: copy,
        };
        let p = h.withdraw_second_auditor(keys(), &a, &to_c, None).unwrap();
        assert_eq!(format!("{p:?}"), "SecondWithdrawal { .. }");
        let w = &p.withdrawal;
        let out = SecondWithdrawBytes {
            withdraw: w.out.clone(),
            c_wa2: p.c_wa2,
            a6: p.a6,
        };
        let named = SecondAuditorBytes {
            y_c: c.y.clone().try_into().unwrap(),
            ua: c.ua,
            pay_id: PAY_ID,
        };
        let (id, st) = (w.circuit_id, &w.statement);
        verify_withdraw_second_bytes(&vk(id), id, st, &named, &out).unwrap();
        let args = p.entry_args();
        let t = withdraw_hidden_second_auditor(&d, &statement_fields(&args, "w", false)).unwrap();
        assert_eq!(t.statement.unwrap().digest().unwrap(), w.out.digest);
        let e = unsigned_entry(
            "ZetherPoolWithdrawHiddenSecondAuditorCtx",
            &x.token(),
            &args,
        );
        e.unwrap();

        // the record `Y ‖ cW ‖ dW ‖ cWa ‖ dWa ‖ cWa2`, inline
        let o = w.out.credit.as_ref().unwrap();
        assert_eq!((o.c_wa != [0; 128], o.d_wa != [0; 128]), (copy, true));
        let record = [&y, &o.c_w, &o.d_w, &o.c_wa, &o.d_wa, &p.c_wa2].map(|q| &q[..]);
        let nf = w.out.nf;
        let mut first = [0u8; 32];
        first[8..12].copy_from_slice(&3u32.to_be_bytes());
        let mut credit = vec![word(&slot(&nf, 173, 0), &first)];
        let rest = bytes_words(&slot(&nf, 173, 1), &record.concat());
        credit.extend(rest.as_array().unwrap().iter().cloned());
        let two = with(
            &two_words(&c.ua, copy, true, 1, 4),
            &json!({"payIdWords": pay_words(&nf, &PAY_ID)}),
        );
        let land = with(&two, &json!({"creditWords": credit}));

        let v = c_words(&x, &c.k, &nf, &land);
        let read = c.k.read_second_auditor(&bytes(&v)).unwrap();
        assert_eq!(read.legs, [(x.bob.ua, SecondAmount::Value(600))]);
        assert_eq!(
            (read.payer, read.pay_id),
            (None, PAY_ID),
            "no payer to tell"
        );
        assert_eq!((read.landed_block, read.entry_ref), (BLOCK, nf));
        refused(&c.k, &v);
        let one = with(&v, &json!({"index": 0}));
        let opened = c.k.disclose_second_auditor(&bytes(&one)).unwrap();
        assert_eq!(
            (opened.index, opened.amount, opened.entry_ref),
            (0, 600, nf)
        );

        // the payee: by the token's index, and by the pool's pages
        let want = Some(SecondAuditorOf {
            ua: c.ua,
            state_copy: copy,
            pay_id: PAY_ID,
        });
        let mut s = spend_record(nf, 5, 1, 5, w.out.wmemo);
        let of = |k: &str| -> Word { ztax::h(&two[k]).try_into().unwrap() };
        let beside = [
            of("entrySecondAuditor"),
            of("entrySecondAuditorMeta"),
            PAY_ID,
        ];
        s.second = Some(beside);
        let v = payout(&x, &x.bob.k, &s, &two, json!({"creditWords": credit}));
        let got = x.bob.k.read_credits(3, &[bytes(&v)]).unwrap().remove(0);
        let hidden = ZetherCredit::PoolHidden {
            nullifier: nf,
            amount: 600,
            second: want,
        };
        assert!(got == Ok(hidden));
        let mut v = with(&x.location(&x.bob.k), &land);
        v["nf"] = json!(hw(&nf));
        (v["tableBits"], v["boundBits"]) = (json!(18), json!(20));
        let own = x.w.zether_pool_spend(x.bob.ua, x.chain_uid(), x.token());
        let own = own.unwrap();
        let by = |s: &PoolSpendRecord, v: &Value| {
            recover(
                &x,
                &own,
                &x.bob.k,
                &l,
                w.out.change_leaf,
                s,
                std::slice::from_ref(v),
            )
        };
        let out = by(&s, &v).unwrap();
        let [got] = out.credits.as_slice() else {
            panic!("one credit")
        };
        assert_eq!(
            (got.nf, got.w, got.second),
            (nf, PoolAmount::Value(600), want)
        );
        // the spend's kind and the record's words say the same, or nothing is read
        let mut three = s;
        three.record[31] = 3;
        three.second = None;
        let (r, n) = uses(|| by(&three, &v));
        assert_eq!(
            (r.err(), n),
            (Some(Error::Argument), 0),
            "kind 3 with a second auditor"
        );
        let mut built = v.clone();
        for n in ["entrySecondAuditor", "entrySecondAuditorMeta"] {
            built[n] = json!(hw(&[0; 32]));
        }
        built.as_object_mut().unwrap().remove("payIdWords");
        let (r, n) = uses(|| by(&s, &built));
        assert_eq!(
            (r.err(), n),
            (Some(Error::Argument), 0),
            "kind 5 without one"
        );

        // the payer's line goes on past a spend of kind 5
        let out = recover(&x, &h, &x.alice, &l, w.out.change_leaf, &s, &[]).unwrap();
        let line = &out.lines[0];
        assert_eq!(
            (line.spends[0].kind, line.spends[0].w),
            (5, PoolAmount::Value(600))
        );
        assert_eq!(
            (line.end, line.live_v),
            (LineEnd::Live(1), PoolAmount::Value(V - 605))
        );
        assert_eq!(line.spends[0].second, want, "who the payer named");
        // the command says the same of the spend, and of the credit to the payee
        let run = |h: &ZetherPoolSpend, k: &ZetherKey, credits: &[Value], words: Value| {
            let spend = json!({"nf": hw(&nf), "record": hw(&s.record), "wMemo": hw(&s.w_memo)});
            let reference = [&V.to_be_bytes()[..], &l.salt, &[0; 8]].concat();
            let body = json!({"creator": false, "group": false,
                "run": {"start": 0, "pages": [[hw(&l.leaf), hw(&w.out.change_leaf)]], "nextIndex": 2, "deliveries": []},
                "deliveryFirst": 0, "deliveryCount": 0,
                "deposits": [{"label": hw(&l.label), "depositor": hw(&x.alice.ua()), "reference": hw(&reference),
                    "leafIndex": 0, "source": 2}],
                "spends": [with(&spend, &words)], "publicNonces": 8, "transfers": [], "credits": credits, "versions": [1],
                "entries": []});
            let handles = PoolHandles {
                signers: &[],
                ua: None,
                zether: Some(k),
                payment_kem: None,
            };
            h.pool_call("poolRecover", &bytes(&body), &handles)
                .map(|r| serde_json::from_str::<Value>(&r).unwrap())
        };
        let words = json!({"entrySecondAuditor": two["entrySecondAuditor"],
            "entrySecondAuditorMeta": two["entrySecondAuditorMeta"], "entrySecondAuditorPayId": hw(&PAY_ID)});
        let told = json!({"ua": hw(&c.ua), "stateCopy": copy, "payId": hw(&PAY_ID)});
        let got = run(&h, &x.alice, &[], words.clone()).unwrap();
        assert_eq!(got["lines"][0]["spends"][0]["secondAuditor"], told);
        let got = run(&own, &x.bob.k, std::slice::from_ref(&v), words.clone()).unwrap();
        assert_eq!(got["credits"][0]["secondAuditor"], told);
        let mut two_of_three = words;
        let gone = two_of_three.as_object_mut().unwrap();
        gone.remove("entrySecondAuditorPayId").unwrap();
        let bad = run(&h, &x.alice, &[], two_of_three);
        assert_eq!(bad.err(), Some(Error::Argument), "a word not supplied");
        // a record kept without them: followed as before, and its second auditor not told
        let bare = PoolSpendRecord { second: None, ..s };
        let got = recover(&x, &h, &x.alice, &l, w.out.change_leaf, &bare, &[]).unwrap();
        let of = &got.lines[0].spends[0];
        assert_eq!(
            (of.kind, of.w, of.second),
            (5, PoolAmount::Value(600), None),
            "kept without its words"
        );
        assert_eq!(got.lines[0].end, LineEnd::Live(1));
        // the words beside the record are a kind-5 record's, and a hidden payout's
        let taxed = two_words(&c.ua, copy, true, 2, 5);
        let taxed = [
            c.ua,
            ztax::h(&taxed["entrySecondAuditorMeta"])
                .try_into()
                .unwrap(),
            PAY_ID,
        ];
        for (what, kind, second) in [
            ("kind 5 of another form", 5, Some(taxed)),
            ("kind 5 with none named", 5, Some([[0; 32]; 3])),
            ("kind 3 with the words", 3, Some(beside)),
            ("kind 6 with the words", 6, Some(beside)),
        ] {
            let mut bad = s;
            (bad.record[31], bad.second) = (kind, second);
            let (r, n) = uses(|| recover(&x, &h, &x.alice, &l, w.out.change_leaf, &bad, &[]));
            assert_eq!((r.err(), n), (Some(Error::Argument), 0), "{what}");
        }
    }
}

/// SAU-0004 on a payout: C is no recipient and, where its copy is there, not the state's auditor; the payer is not compared, for the
/// payout names none. Refused before the note is opened.
#[test]
fn second_withdraw_refused() {
    let x = world();
    let (c, h) = (holder(&x.w, "carol"), spend(&x));
    let l = deposit(&x, &h, 7, false);
    let (d, from, page) = (domain(&x), TreeState::empty(), l.leaf);
    let pages = [&page[..]];
    let y: [u8; 128] = x.bob.y.clone().try_into().unwrap();
    let y_a: [u8; 128] = x.auditor.y.clone().try_into().unwrap();
    let alice = x.alice.y();
    let a = withdraw(&d, &from, &pages, &l, &x.bob, &y, &y_a);
    let build = |a: &WithdrawArgs, second: AuditorKey| -> Result<SecondWithdrawal> {
        let s = WithdrawSecondAuditor {
            auditor: second,
            pay_id: [0; 32],
        };
        h.withdraw_second_auditor(keys(), a, &s, None)
    };
    let hidden = |auditor_copy| WithdrawPayout::Hidden {
        y_rcpt: &y,
        auditor_copy,
    };
    let full = Some(WithdrawAuditor {
        full: true,
        ..a.auditor.unwrap()
    });
    let public = WithdrawArgs {
        payout: WithdrawPayout::Public { leg: 0 },
        ..a
    };
    let forced = WithdrawArgs { auditor: full, ..a };
    let not_its = AuditorKey {
        ua: c.ua,
        y: &x.erin.y,
    };
    for (what, a, second) in [
        ("the recipient", &a, auditor(&x.bob)),
        ("the state's auditor with its copy", &a, auditor(&x.auditor)),
        (
            "the state's auditor under FULL",
            &forced,
            auditor(&x.auditor),
        ),
        ("another key", &a, not_its),
        ("a public payout", &public, auditor(&c)),
    ] {
        assert_eq!(build(a, second).err(), Some(Error::Argument), "{what}");
    }
    let without = WithdrawArgs {
        payout: hidden(false),
        ..a
    };
    assert!(build(&without, auditor(&x.auditor)).is_ok(), "no copy");
    let payer = AuditorKey {
        ua: x.alice.ua(),
        y: &alice,
    };
    assert!(
        build(&a, payer).is_ok(),
        "the payer is not known to a payout"
    );
}

/// The words `ZetherPoolSecondAuditorTaxLib` writes for `p`.
fn tax_land(p: &PoolTaxSecondPayment) -> Value {
    let (s, o) = (&p.payment.statement, &p.payment.out);
    let mut record = Vec::new();
    for (j, (y, l)) in s.keys.iter().zip(&o.legs).enumerate() {
        for q in [y, &l.c, &o.d_w, &l.c_a, &l.d_a] {
            record.extend_from_slice(q);
        }
        if j == 0 {
            record.extend_from_slice(&p.c_a2);
        }
    }
    let copy = o.legs[0].c_a != [0; 128];
    let mut w = [0u8; 32];
    w[8..12].copy_from_slice(&(s.key_epoch as u32).to_be_bytes());
    w[12..].fill(0xC1);
    let mut flags = u8::from(o.legs.len() == 3) | u8::from(copy) << 1;
    let mut data = Vec::new();
    for e in &o.envelopes {
        flags |= 4 << e.role as u8;
        data.extend_from_slice(&e.bytes);
        data.extend(e.kem_version.to_be_bytes());
    }
    let mut t = [0u8; 32];
    (t[31], t[30]) = (s.tax_class, flags);
    t[4..10].copy_from_slice(&[0, flags & 1, 0, 2, 0, 3]);
    t[10..30].fill(0xC2);
    let mut memo = [0u8; 32];
    memo[8..].copy_from_slice(&o.split_memo);
    let b = &s.block;
    let tax: Vec<Value> = [t, b.payee, b.tax_account, b.fee_payee, b.pay_id, memo]
        .iter()
        .zip(0..)
        .map(|(w, i)| word(&slot(&o.nf, 175, i), w))
        .collect();
    let mut v = two_words(&p.second_auditor, copy, true, o.legs.len(), 5);
    v["creditWords"] = json!([word(&slot(&o.nf, 174, 0), &w)]);
    v["blob"] = blob(&[0xC1; 20], &record);
    v["taxWords"] = tax.into();
    v["envelopeBlob"] = blob(&[0xC2; 20], &data);
    v
}

/// The taxed payment from the pool with C on the payee's leg, with the state's copies and without: verified, its statement rebuilt,
/// and read from the words of kind 6 by C, each receiver and the payer, whose split memo is the twin's.
#[test]
fn second_pool_tax_built_and_read() {
    let x = world();
    let (c, h) = (holder(&x.w, "carol"), spend(&x));
    let a = auditor(&x.auditor);
    for (mode, copies) in [
        (ZetherAuditorRead::Required(a), true),
        (ZetherAuditorRead::Optional(a), false),
    ] {
        let l = deposit(&x, &h, 7, false);
        let mut r = x.read();
        r.auditor = Some(mode);
        let pay = TaxPayment {
            audited: false,
            reference: PayReference::Sealed {
                meta: meta(),
                to: SealTo::PayeeAndTaxAccount,
            },
            ..payment(&x)
        };
        let (from, page) = (TreeState::empty(), l.leaf);
        let pages = [&page[..]];
        let mut args = args(&from, &pages, 0, own(&l), false);
        args.relayer = RELAYER;
        let cache = &mut KemCache::default();
        let p = h
            .pay_with_tax_second_auditor(keys(), &args, &r, &pay, &auditor(&c), cache, None)
            .unwrap();
        let t = &p.payment;
        let out = TaxWithdrawSecondBytes {
            withdraw: t.out.clone(),
            c_a2: p.c_a2,
            a7: p.a7,
        };
        let named = TaxSecondBytes {
            y_c: c.y.clone().try_into().unwrap(),
            ua: c.ua,
        };
        let id = t.circuit_id;
        verify_tax_withdraw_second_bytes(&vk(id), id, &t.statement, &named, &out).unwrap();
        assert!(!format!("{p:?}").contains("500"));
        let e = p.entry_args();
        let f = statement_fields(&e, "p", false);
        let digest = |f: &Value| {
            let s = pay_with_tax_second_auditor(&domain(&x), f)
                .unwrap()
                .statement;
            s.unwrap().digest().unwrap()
        };
        assert_eq!(digest(&f), t.out.digest);
        for path in [
            "/p/relayer",
            "/a/secondAuditorUA",
            "/a/cA2/y1",
            "/a/splitMemo",
        ] {
            assert_ne!(digest(&flipped(&f, path)), t.out.digest, "{path}");
        }
        assert_eq!(digest(&flipped(&f, "/a/a7/y1")), t.out.digest);
        unsigned_entry("ZetherPoolPayWithTaxSecondAuditorCtx", &x.token(), &e).unwrap();

        let (nf, land) = (t.out.nf, tax_land(&p));
        let mut v = c_words(&x, &c.k, &nf, &land);
        v.as_object_mut().unwrap().remove("envelopeBlob");
        let read = c.k.read_second_auditor(&bytes(&v)).unwrap();
        assert_eq!(
            read.legs,
            [(x.bob.ua, SecondAmount::Value(500))],
            "the payee's leg alone"
        );
        assert_eq!((read.payer, read.pay_id), (None, t.shown.pay_id));
        refused(&c.k, &v);

        let second = Some(SecondAuditorOf {
            ua: c.ua,
            state_copy: copies,
            pay_id: t.shown.pay_id,
        });
        let s = spend_record(nf, 6, 1, 5, t.out.wmemo);
        let at = |k: &ZetherKey| {
            let mut v = with(&x.location(k), &land);
            v["nf"] = json!(hw(&nf));
            (v["tableBits"], v["boundBits"]) = (json!(18), json!(20));
            v
        };
        for (who, amount, receiver) in [
            (&x.bob, 500, Receiver::Payee),
            (&x.dave, 50, Receiver::TaxAccount),
            (&x.erin, 5, Receiver::FeePayee),
        ] {
            let own = x.w.zether_pool_spend(who.ua, x.chain_uid(), x.token());
            let out = recover(
                &x,
                &own.unwrap(),
                &who.k,
                &l,
                t.out.change_leaf,
                &s,
                &[at(&who.k)],
            );
            let out = out.unwrap();
            let [got] = out.taxed.as_slice() else {
                panic!("one credit")
            };
            assert_eq!(
                (got.receiver, got.amount),
                (receiver, PoolAmount::Value(amount))
            );
            assert_eq!((got.second, got.pay_id), (second, t.shown.pay_id));
            let two = json!({"entrySecondAuditor": land["entrySecondAuditor"], "entrySecondAuditorMeta": land["entrySecondAuditorMeta"]});
            let words = json!({"creditWords": land["creditWords"], "blob": land["blob"], "taxWords": land["taxWords"],
                "envelopeBlob": land["envelopeBlob"]});
            let v = payout(&x, &who.k, &s, &two, words);
            let got = who.k.read_credits(3, &[bytes(&v)]).unwrap().remove(0);
            let Ok(ZetherCredit::PoolTaxed(got)) = got else {
                panic!("the taxed payment")
            };
            assert_eq!(
                (got.amount, got.second),
                (PoolAmount::Value(amount), second)
            );
        }
        // the payer: the split, the parties and both envelopes, the record hashed as stored with C's copy
        let mut v = at(&x.alice);
        v["kemPkPayee"] = json!(hw(&x.bob.kem_pk[0]));
        v["kemPkTax"] = json!(hw(&x.dave.kem_pk[1]));
        let out = recover(&x, &h, &x.alice, &l, t.out.change_leaf, &s, &[v]).unwrap();
        let [paid] = out.paid.as_slice() else {
            panic!("one payment")
        };
        assert_eq!(paid.split, [500, 50, 5].map(PoolAmount::Unverified));
        assert_eq!((paid.payee, paid.second), (x.bob.ua, second));
        for r in &paid.references {
            assert!(matches!(r, SentReference::Opened(r) if r.pay_no == meta().pay_no));
        }
        assert_eq!(out.lines[0].live_v, PoolAmount::Value(V - 560));
    }
}

/// C among the parties of a taxed payout, or under another key: refused with the reason, before the note is opened.
#[test]
fn second_pool_tax_refused() {
    let x = world();
    let (c, h) = (holder(&x.w, "carol"), spend(&x));
    let l = deposit(&x, &h, 7, false);
    let (from, page) = (TreeState::empty(), l.leaf);
    let pages = [&page[..]];
    let args = args(&from, &pages, 0, own(&l), false);
    let party = ZetherTaxError::Input("the second auditor is a party of the payment");
    let other = AuditorKey {
        ua: c.ua,
        y: &x.bob.y,
    };
    let key = ZetherTaxError::Input("the second auditor's key is not its UA's");
    for (what, second, e) in [
        ("the payee", auditor(&x.bob), &party),
        ("the tax account", auditor(&x.dave), &party),
        ("the fee's payee", auditor(&x.erin), &party),
        ("the state's auditor", auditor(&x.auditor), &party),
        ("another key", other, &key),
    ] {
        let (r, p) = (x.read(), payment(&x));
        let cache = &mut KemCache::default();
        let got = h.pay_with_tax_second_auditor(keys(), &args, &r, &p, &second, cache, None);
        assert_eq!(got.err().as_ref(), Some(e), "{what}");
    }
}
