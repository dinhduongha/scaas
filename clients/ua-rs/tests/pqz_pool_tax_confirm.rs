// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The one confirmation of a taxed payment from the pool (PPX-0030, PPX-0031, PPX-0050): every value of its three structs is
//! returned before anything is encrypted or proved, but the two hashes of ciphertexts that do not exist yet; what is built carries
//! the confirmed values; one changed value builds nothing. The warnings, and the count of the deposits that could have paid.
//! UNAUDITED.
// a build without a pool makes no payment from it
#![cfg(not(feature = "pqz-set-n2816-kmax65536"))]
#[path = "support/pool_tax.rs"]
mod pool_tax;
use pool_tax::*;
use pqz_ffi::pool::hash::PoolMatrix;
use scaas_ua::facade::pqz::{KeyCache, TaxError};
use scaas_ua::facade::pqz_pool::{
    vectors_pqz_pool_payouts, PqzPoolRules, PqzPoolTaxConfirmed, PqzPoolTaxDeposits,
    PqzPoolTaxFeasible, PqzPoolTaxShown, PqzPoolTaxWarning,
};
use scaas_ua::facade::pqz_pool::{PqzPoolEntry, PqzPoolOpening};
use scaas_ua::wallet::{pqz_pool_typed_data, Error};
use serde_json::{json, Value};

/// The fields of a struct whose values are hashes of ciphertexts, made after the confirmation: the pinned list.
const DERIVED: [&str; 2] = ["openingsHash", "linkHash"];

fn refused() -> Option<TaxError> {
    Some(Error::PolicyRefused.into())
}
/// `shown` holds exactly the struct's fields but [`DERIVED`]'s: with those it is the whole struct, without any other it is none.
fn complete(name: &str, shown: &Value, hash: Option<&str>) {
    let typed = |m: &Value| pqz_pool_typed_data(name, &TOKEN, DOMAIN.chain_id, &UID, m);
    let mut m = shown.clone();
    for k in DERIVED {
        assert!(m.get(k).is_none(), "{name}: {k} before the confirmation");
    }
    if let Some(k) = hash {
        assert!(typed(&m).is_err(), "{name}: {k} is said to be missing");
        m[k] = hx(&[0; 32]).into();
    }
    typed(&m).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    for k in shown.as_object().unwrap().keys() {
        let mut less = m.clone();
        less.as_object_mut().unwrap().remove(k);
        assert!(typed(&less).is_err(), "{name}: {k}");
    }
}

/// See the module's line. On a token with openings, the auditor and the link, and on one with neither.
#[test]
fn pool_tax_shown_values_complete() {
    let linked = PqzPoolRules {
        auditor_link: true,
        ..OPENING
    };
    let w = world(PoolMatrix::Mds);
    for (rules, fee_b) in [(linked, 0), (NO_AUDITOR, 3)] {
        let fee = fee_b == 0;
        let before = (counters(), vectors_pqz_pool_payouts());
        let made = w
            .prepare(rules, fee_b, &read(&rules), &payment(fee))
            .unwrap();
        assert_eq!(
            (counters(), vectors_pqz_pool_payouts()),
            before,
            "nothing encrypted, sealed or proved for the values"
        );
        let s = made.shown();
        let a = s.step_a.as_ref().unwrap();
        complete("PqzPoolWithdrawStepA", a, None);
        complete("PqzPoolPayWithTax", &s.step_b, Some("openingsHash"));
        assert_eq!(s.link.is_some(), rules.auditor_link);
        if let Some(l) = &s.link {
            complete("PqzPoolLinkOpen", l, Some("linkHash"));
        }
        // the amounts add up on the screen as they do in the proofs
        let (value, change) = s.note.unwrap();
        let fee_l = if rules.auditor_link { FEE_L } else { 0 };
        assert_eq!(
            (s.net, s.tax, s.hidden_fee),
            (1000, 100, if fee { 13 } else { 0 })
        );
        assert_eq!(s.total, s.net + s.tax + s.hidden_fee);
        assert_eq!((value, s.fee_b), (V, fee_b));
        assert_eq!(value, FEE_A + fee_b + fee_l + s.total + change);
        assert_eq!((s.chain_id, s.payee), (DOMAIN.chain_id, PAYEE));
        assert_eq!(h(&a["recipient"]), PAYEE);
        assert_eq!(h(&s.step_b["taxAccount"]), TAX);
        assert_eq!(h(&s.step_b["feePayee"]), if fee { FEE } else { [0; 32] });
        assert_eq!(s.auditor, rules.auditor.then_some((AUD, EPOCH, 4)));
        assert_eq!(s.class.id, 1);
        assert!(s.pay_no_readers.is_empty() && s.envelopes.is_empty());
        for (v, by) in [(a, SENDER_A), (&s.step_b, SENDER_B)] {
            assert_eq!(h(&v["relayer"]), by.relayer);
            assert_eq!(h(&v["feeRecipient"]), by.fee_recipient);
            assert_eq!(v["validUntilBlock"], by.valid_until_block);
        }
        assert_eq!(
            format!("{s:?}{made:?}"),
            "PqzPoolTaxShownPqzPoolTaxPrepared"
        );

        // one value not carried back: nothing is built, by any of the three calls
        type Change = fn(&mut PqzPoolTaxShown);
        let changes: [(&str, Change); 8] = [
            ("the fee payee", |s| {
                s.step_b["feePayee"] = hx(&[1; 32]).into()
            }),
            ("the hidden fee", |s| s.hidden_fee += 1),
            ("the relayer", |s| s.step_b["relayer"] = hx(&[1; 20]).into()),
            ("the last block", |s| s.step_b["validUntilBlock"] = json!(1)),
            ("step A's fee", |s| {
                s.step_a.as_mut().unwrap()["fee"] = json!(12)
            }),
            ("the auditor", |s| s.auditor = Some((UA, 0, 0))),
            ("the count", |s| s.feasible = PqzPoolTaxFeasible::Of(99)),
            ("a hash given by the caller", |s| {
                s.step_b["openingsHash"] = hx(&[0; 32]).into()
            }),
        ];
        let after = landed(a, &rules);
        let args = w.args(rules);
        for (what, f) in changes {
            let mut c = yes(&made);
            f(&mut c.shown);
            assert_eq!(
                w.h.prove_tax_step_a(&args, &made, &c).err(),
                refused(),
                "{what}"
            );
            assert_eq!(w.h.prove_tax_link(&made, &c).err(), refused(), "{what}");
            assert_eq!(
                w.h.prove_tax_step_b(&made, &after, &c).err(),
                refused(),
                "{what}"
            );
        }
        // nor from other inputs than the confirmed ones
        let mut other = w.args(rules);
        other.fee += 1;
        assert_eq!(
            w.h.prove_tax_step_a(&other, &made, &yes(&made)).err(),
            refused()
        );
        let mut other = w.args(rules);
        other.sender.relayer = [1; 20];
        assert_eq!(
            w.h.prove_tax_step_a(&other, &made, &yes(&made)).err(),
            refused()
        );
        assert_eq!((counters(), vectors_pqz_pool_payouts()), before);

        // the control: what is built carries the confirmed values, and the hashes of what was made of them
        let c = yes(&made);
        assert_eq!(&w.h.prove_tax_step_a(&args, &made, &c).unwrap().op, a);
        let mut b = w.h.prove_tax_step_b(&made, &after, &c).unwrap().op;
        let hash = b.as_object_mut().unwrap().remove("openingsHash").unwrap();
        assert_eq!(h(&hash) != [0; 32], rules.opening);
        assert_eq!(b, s.step_b);
        if rules.auditor_link {
            let mut l = w.h.prove_tax_link(&made, &c).unwrap().op;
            let hash = l.as_object_mut().unwrap().remove("linkHash").unwrap();
            assert_ne!(h(&hash), [0; 32]);
            assert_eq!(Some(&l), s.link.as_ref());
        }
    }
}

/// A payment under a `payId` of the wallet's own record, and a hidden fee above the quote or, without one, above the public
/// floor (1 % of 1,000 is 10; the fee is 13).
#[test]
#[allow(non_snake_case)]
fn pool_tax_warns_paid_payId() {
    use PqzPoolTaxWarning::*;
    let w = world(PoolMatrix::Mds);
    let (a, r) = (w.args(PLAIN), read(&PLAIN));
    let d = deposits(0);
    let warned = |amount: u128, quote: Option<u64>, paid: &[[u8; 32]]| {
        let mut p = payment(true);
        p.hidden_fee.as_mut().unwrap().amount = amount;
        let mut x = pay(&r, &p, Some(&d));
        (x.quote, x.paid) = (quote, paid);
        let cache = &mut KeyCache::default();
        let made = w.h.prepare_tax_payment(&a, 0, None, &x, cache).unwrap();
        made.shown().warnings.clone()
    };
    let paid = [[1; 32], [0x1D; 32]];
    assert_eq!(warned(13, Some(13), &paid), [PaidPayId]);
    assert_eq!(warned(13, Some(13), &paid[..1]), []);
    assert_eq!(warned(13, Some(12), &[]), [FeeAboveQuote]);
    assert_eq!(warned(11, None, &[]), [FeeAboveFloor]);
    assert_eq!(warned(10, None, &[]), []);
    assert_eq!(warned(11, Some(11), &[]), [], "the quote, not the floor");

    // another party's deposit for this wallet: under `CREATOR` its maker recognizes the payment
    let entry = PqzPoolEntry {
        mark: scaas_ua::facade::pqz_pool::POOL_ENTRY_REOPENABLE,
        by_deposit: true,
        deposit_no: NO.into(),
        leaf_index: 3,
        version: 0,
        k: 0,
        v: V,
        beta: false,
        rho: w.rho,
        seed_leg: [0; 32],
        other: false,
        word: [0; 8],
    };
    let entry = w.h.vectors_keep_entry(&w.t, &entry).unwrap();
    let p = payment(true);
    let mut x = pay(&r, &p, Some(&d));
    x.quote = Some(13);
    let creator = PqzPoolRules {
        creator: true,
        ..PLAIN
    };
    for (rules, kept, want) in [
        (creator, true, &[CreatorRecognizes][..]),
        (creator, false, &[]),
        (PLAIN, true, &[]),
    ] {
        let mut a = w.args(rules);
        if kept {
            a.note.opening = PqzPoolOpening::Kept(&entry);
        }
        let cache = &mut KeyCache::default();
        let made = w.h.prepare_tax_payment(&a, 0, None, &x, cache).unwrap();
        assert_eq!(made.shown().warnings, want);
    }
}

/// The deposits that could have paid: need = 11 (step A's fee) + 550 (500 and its tax) + 5 (the hidden fee's floor) = 566.
/// One, or perhaps one, or an unknown number is confirmed on its own.
#[test]
fn pool_tax_feasible_deposits() {
    use PqzPoolTaxFeasible::*;
    let w = world(PoolMatrix::Mds);
    let (a, r, p) = (w.args(PLAIN), read(&PLAIN), payment(true));
    let set = |admitted: &[(u32, Option<u64>)], own: &[u32], foreign| PqzPoolTaxDeposits {
        step_a_fees: FEE_A,
        admitted: admitted.to_vec(),
        own_ended: own.to_vec(),
        foreign_ragequits: foreign,
    };
    let prepare = |d: Option<&PqzPoolTaxDeposits>| {
        let cache = &mut KeyCache::default();
        w.h.prepare_tax_payment(&a, 0, None, &pay(&r, &p, d), cache)
    };
    let (small, just, hidden) = ((1, Some(565)), (2, Some(566)), (3, None));
    let big = (4, Some(u64::MAX));
    for (d, want) in [
        (set(&[small, just], &[], 0), One),
        (set(&[just, hidden], &[], 0), Of(2)),
        (set(&[just, hidden], &[3], 0), One),
        (set(&[just, hidden], &[], 1), MaybeOne),
        (set(&[just, hidden], &[], 5), MaybeOne),
        (set(&[just, hidden, big], &[], 1), Of(2)),
        (set(&[small], &[], 0), One),
    ] {
        assert_eq!(prepare(Some(&d)).unwrap().shown().feasible, want, "{d:?}");
    }
    // a public `feeB` of 3 and no hidden fee, so no floor of one: need = 11 + 550 + 3 = 564
    let open = payment(false);
    for (v, want) in [(563, One), (564, Of(2))] {
        let d = set(&[big, (5, Some(v))], &[], 0);
        let cache = &mut KeyCache::default();
        let made =
            w.h.prepare_tax_payment(&a, 3, None, &pay(&r, &open, Some(&d)), cache);
        assert_eq!(made.unwrap().shown().feasible, want, "{v}");
    }
    let mut stale = set(&[just], &[], 0);
    stale.step_a_fees += 1;
    let e = prepare(Some(&stale)).err();
    assert_eq!(e, Some(Error::Argument.into()), "counted under other fees");

    for d in [
        None,
        Some(set(&[just], &[], 0)),
        Some(set(&[just, hidden], &[], 1)),
    ] {
        let made = prepare(d.as_ref()).unwrap();
        let after = landed(made.shown().step_a.as_ref().unwrap(), &PLAIN);
        let before = counters();
        let mut c = PqzPoolTaxConfirmed {
            shown: made.shown().clone(),
            one_deposit: false,
        };
        let e = w.h.prove_tax_step_b(&made, &after, &c).err();
        assert_eq!(e, refused(), "its own confirmation: {d:?}");
        assert_eq!(counters(), before);
        c.one_deposit = true;
        assert!(w.h.prove_tax_step_b(&made, &after, &c).is_ok(), "control");
    }
}
