// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Op 17, `R_NOTE_OUT_TAX` (spec 2026-12-22-pqz-pool-taxed-payment, PPX-0010, PPX-0012, PPX-0015): positives at every tag of the
//! set and both matrices over the four kinds of terms and both fee modes; per row a witness that breaks that row only,
//! refused by the honest prover under its name and, proved without its check, by the verifier; per leg, copy and group a
//! ciphertext of another amount or another `r`. Each one's mutant (`TAX_TASK=PA3`) is killed by it.
//! Op 22, the same payment with the second auditor's copy of the payee's leg (spec 2026-12-27-second-auditor, SAU-0028), runs through
//! every one of them, and its copy through its own lies. UNAUDITED.
#![cfg(feature = "test-hooks")]

mod common;

use common::parse;
use pqz_stmt::pool::{Body, Flags, NoteOutTax, PoolName, OP_POOL_NOTE_OUT};
use pqz_stmt::tax::TaxBlock;
use pqzh_ligero::fq::Fq;
use pqzh_ligero::pool::fixture::tax::{fee_leg, groups, terms, Lie, Tax};
use pqzh_ligero::pool::fixture::{honest, At, Fixture};
use pqzh_ligero::pool::hooks::Cheat;
use pqzh_ligero::pool::rel::{self, Wit};
use pqzh_ligero::pool::tax::{refusal, NoteOutTaxWit};
use pqzh_ligero::pool::PoolMatrix::{self, Mds, P2};
use pqzh_ligero::pool::{max_proof_len_of, rel::pool_id};
use pqzh_ligero::Params;

/// the variants of ops 17 and 22 at this set
fn all() -> Vec<(PoolName, bool)> {
    let aud2 = pqz_stmt::pool::aud2_variants().filter(|(n, _)| !groups(*n).is_empty());
    let v: Vec<_> = pqz_stmt::pool::tax_variants()
        .chain(aud2)
        .map(|(n, f)| (n, f.u))
        .collect();
    if pqz_stmt::pool::HAS_POOL {
        assert!(v.len() >= 5 + 5, "{v:?}");
    }
    v
}

/// the taxed payout's part of a statement of either op
fn body(fx: &Fixture) -> &NoteOutTax {
    match &fx.stmt.body {
        Body::NoteOutTax(b) | Body::NoteOutTaxAud2(b, _) => b,
        _ => panic!("op 17 or 22"),
    }
}

fn build(t: &Tax, lie: Lie) -> Fixture {
    t.build(&At::l0(), lie)
}

/// the honest prover's proof, verified; or its refusal
fn honest_run(fx: &Fixture) -> Result<(), &'static str> {
    let (s, p) = (fx.bytes(), Params::proven());
    let pf = rel::prove(fx.op, &s, &fx.wit, [3; 32], &p)?;
    assert!((1..=max_proof_len_of(fx.op, &s).unwrap()).contains(&pf.len()));
    assert!(rel::verify(fx.op, &s, &pf, &p), "an honest proof");
    Ok(())
}

/// a proof made without the prover's check, `cheat` in force, against the verifier
fn hooked(fx: &Fixture, cheat: Option<Cheat>) -> bool {
    let (s, p) = (fx.bytes(), Params::proven());
    let pf = rel::prove_cheat(fx.op, &s, &fx.wit, [3; 32], &p, cheat).expect("proves");
    rel::verify(fx.op, &s, &pf, &p)
}

/// the two refusals of one witness: the honest prover's, `name`, and the verifier's of the proof made without it
fn refused(what: &str, fx: &Fixture, name: &str) {
    assert_eq!(honest_run(fx), Err(name), "{what}: the honest prover");
    assert!(!hooked(fx, None), "{what}: the verifier");
}

/// the kinds of terms: T1; T2 with and without its upper bound; T3. No `minAmt`
fn kinds() -> [(&'static str, TaxBlock, [u64; 2]); 4] {
    let t = |lo, floor, hi, cap| TaxBlock {
        tax_rate_lo: lo,
        tax_floor: floor,
        tax_rate_hi: hi,
        tax_cap: cap,
        min_amt: 0,
        ..terms(PoolName::NoteOutTax)
    };
    [
        ("T1 10 %", t(100_000, 0, 100_000, 0), [1_009, 100]),
        ("T2 8-10 %", t(80_000, 0, 100_000, 0), [1_009, 90]),
        (
            "T2 8 %, no cap",
            t(80_000, 0, 1_000_000, u64::MAX),
            [1_009, 5_000],
        ),
        ("T3 floor 5", t(0, 5, 1_000_000, u64::MAX), [0, 5]),
    ]
}

fn with(n: PoolName, aud: bool, m: PoolMatrix, b: &TaxBlock, amounts: &[u64]) -> Tax {
    Tax {
        name: n,
        aud,
        m,
        block: *b,
        amounts: amounts.to_vec(),
    }
}

/// `b` with the fee leg's words: mode (c) a floor, mode (d) a rate
fn fee(b: &TaxBlock, rate: u64, floor: u64) -> TaxBlock {
    TaxBlock {
        fee_payee: [0x23; 32],
        fee_rate_lo: rate,
        fee_floor: floor,
        ..*b
    }
}

/// PPX-0012: one group for two legs; three legs in one group or two by the set's tags, the fee leg alone in the second
#[test]
fn groups_per_form() {
    for (n, aud) in all() {
        let fx = build(&Tax::new(n, aud, Mds), Lie::None);
        let (b, Wit::NoteOutTax(w)) = (body(&fx), &fx.wit) else {
            panic!("op 17 or 22")
        };
        let g = groups(n);
        assert_eq!(g, n.leg_groups(), "{n:?}");
        assert_eq!(fx.op, if n.aud2() { 22 } else { 17 });
        assert_eq!(fx.stmt.body.second().is_some(), n.aud2(), "{n:?}");
        let c = w.legs.iter().map(|l| l.e2_c.is_some());
        let c: Vec<_> = c.collect();
        assert_eq!(c[0], n.aud2(), "{n:?}: C reads the payee's leg");
        assert!(c[1..].iter().all(|&x| !x), "{n:?}: and no other");
        assert_eq!((b.u.len(), w.groups.len()), (g.len(), g.len()), "{n:?}");
        assert_eq!(b.legs.len(), g.iter().sum::<usize>(), "{n:?}");
        assert_eq!(b.legs.iter().all(|l| l.v_a.is_some()), aud, "{n:?}");
        assert_eq!(b.pk_a.is_some(), aud, "{n:?}");
        assert_eq!(fx.stmt.header.psid, pool_id(n, Mds));
        assert_ne!(fx.stmt.header.psid, pool_id(PoolName::NoteOut, Mds));
    }
}

/// a valid proof per tag and matrix; per tag every kind of terms, and with the fee leg both fee modes
#[test]
fn positives() {
    for (n, aud) in all() {
        let three = fee_leg(n);
        for m in [Mds, P2] {
            honest_run(&build(&Tax::new(n, aud, m), Lie::None))
                .unwrap_or_else(|e| panic!("{n:?} {m:?}: {e}"));
        }
        for (what, b, [net, tax]) in kinds() {
            if !three {
                let r = honest_run(&build(&with(n, aud, Mds, &b, &[net, tax]), Lie::None));
                assert_eq!(r, Ok(()), "{n:?} U{} {what}", aud as u8);
                continue;
            }
            for (mode, b, f) in [
                ("c", fee(&b, 0, 7), 7),
                ("d", fee(&b, 10_000, 0), net / 100),
            ] {
                let r = honest_run(&build(&with(n, aud, Mds, &b, &[net, tax, f]), Lie::None));
                assert_eq!(r, Ok(()), "{n:?} U{} {what} ({mode})", aud as u8);
            }
        }
    }
}

/// the largest amounts: `N + T = 2^64 - 1`, every carry and digit at its end
#[test]
fn top_of_the_range() {
    let (_, b, _) = kinds()[0];
    let t = with(
        PoolName::NoteOutTax,
        false,
        Mds,
        &b,
        &[16_769_767_339_735_956_014, 1_676_976_733_973_595_601],
    );
    assert_eq!(honest_run(&build(&t, Lie::None)), Ok(()));
    let (_, b, _) = kinds()[3];
    let t = with(
        PoolName::NoteOutTax,
        false,
        Mds,
        &b,
        &[1_000, u64::MAX - 1_000],
    );
    assert_eq!(honest_run(&build(&t, Lie::None)), Ok(()));
}

/// the carries of rows L and U at their ends, -2,000,000 and 1,999,999: runs of the digit 15 in `N`, the floor and the cap over
/// zeros of `T`
#[test]
fn carries_at_their_ends() {
    let f = 0xffff_ffff;
    let b = TaxBlock {
        tax_rate_lo: 1_000_000,
        tax_floor: f,
        tax_rate_hi: 1_000_000,
        tax_cap: u64::MAX,
        min_amt: 0,
        ..terms(PoolName::NoteOutTax)
    };
    let t = with(PoolName::NoteOutTax, false, Mds, &b, &[f, 2 << 32]);
    assert_eq!(honest_run(&build(&t, Lie::None)), Ok(()));
}

/// row L where one wrong unit of a constant shows: the rounding term at a net its rate divides, `10^6` at the top of the range
#[test]
fn the_floor_is_exact() {
    let (_, b, _) = kinds()[0];
    let t = |n, t| {
        build(
            &with(PoolName::NoteOutTax, false, Mds, &b, &[n, t]),
            Lie::None,
        )
    };
    assert_eq!(honest_run(&t(1_000, 100)), Ok(()), "the control");
    refused("1,000 / 99", &t(1_000, 99), "TAX_BELOW_FLOOR");
    let (n, tax) = (16_769_767_339_735_956_014, 1_676_976_733_973_595_601);
    refused("the top", &t(n, tax - 1), "TAX_BELOW_FLOOR");
}

/// rows L, U, M: one unit past each, every other row met; the accepted neighbour beside each
#[test]
fn a_bound_broken_is_refused() {
    for (n, aud) in all() {
        let t = Tax::new(n, aud, Mds);
        let ok = |a: [u64; 2]| {
            let mut t = t.clone();
            t.amounts[..2].copy_from_slice(&a);
            t
        };
        assert_eq!(
            honest_run(&build(&ok([1_009, 100]), Lie::None)),
            Ok(()),
            "the control"
        );
        assert_eq!(
            honest_run(&build(&ok([500, 50]), Lie::None)),
            Ok(()),
            "the control of M"
        );
        refused("L", &build(&ok([1_009, 99]), Lie::None), "TAX_BELOW_FLOOR");
        refused("U", &build(&ok([1_009, 101]), Lie::None), "TAX_ABOVE_CAP");
        refused("M", &build(&ok([499, 49]), Lie::None), "NET_BELOW_MIN");
    }
}

/// row F in both modes, at each shape with the fee leg
#[test]
fn a_fee_below_its_floor_is_refused() {
    let (_, b, a) = kinds()[0];
    for (n, aud) in all().into_iter().filter(|&(n, _)| fee_leg(n)) {
        for (what, b, f) in [("c", fee(&b, 0, 7), 7), ("d", fee(&b, 10_000, 0), 10)] {
            let t = |f| build(&with(n, aud, Mds, &b, &[a[0], a[1], f]), Lie::None);
            assert_eq!(honest_run(&t(f)), Ok(()), "{n:?} ({what}): the control");
            refused(what, &t(f - 1), "FEE_BELOW_FLOOR");
        }
    }
}

/// every shape: `cw` one unit above the legs' sum; another amount in each leg, the payee's too, and in each copy; a copy at
/// another window; each group's `u` under another `r`
#[test]
fn a_lying_sender_is_refused() {
    for (n, aud) in all() {
        let t = Tax::new(n, aud, Mds);
        assert!(hooked(&build(&t, Lie::None), None), "the control");
        refused("sum", &build(&t, Lie::Sum), "POOL_TAX_SUM");
        let mut fx = build(&t, Lie::None);
        if let Body::NoteOutTax(b) | Body::NoteOutTaxAud2(b, _) = &mut fx.stmt.body {
            b.cw[7] ^= 1;
        }
        refused("cw", &fx, "witness");
        for j in 0..t.amounts.len() {
            refused(
                &format!("{n:?} leg {j}"),
                &build(&t, Lie::Leg(j)),
                "witness",
            );
            if aud {
                refused(
                    &format!("{n:?} copy {j}"),
                    &build(&t, Lie::Copy(j)),
                    "witness",
                );
            }
        }
        if n.aud2() {
            for (what, lie) in [("amount", Lie::Second), ("window", Lie::SecondWindow)] {
                let fx = build(&t, lie);
                refused(&format!("{n:?} U{} C's {what}", aud as u8), &fx, "witness");
            }
        }
        for g in 0..groups(n).len() {
            refused(&format!("{n:?} u {g}"), &build(&t, Lie::U(g)), "witness");
        }
    }
}

/// SAU-0020: the `e2` of C's copy at `BETA_2` is proved, one unit over it is not
#[test]
fn a_second_copy_over_its_norm_is_refused() {
    for (n, aud) in all().into_iter().filter(|x| x.0.aud2()) {
        let t = Tax::new(n, aud, Mds);
        let at = build(&t, Lie::SecondE2(0));
        assert_eq!(honest_run(&at), Ok(()), "{n:?} U{}: at it", aud as u8);
        assert!(!hooked(&build(&t, Lie::SecondE2(1)), None), "{n:?}");
    }
}

/// PPX-0012: the copy of leg `j` stands at the window of `j`'s index in its group, never another
#[test]
fn auditor_windows() {
    for (n, _) in all().into_iter().filter(|x| x.1) {
        let t = Tax::new(n, true, Mds);
        for j in 0..t.amounts.len() {
            refused(
                &format!("{n:?} window {j}"),
                &build(&t, Lie::Window(j)),
                "witness",
            );
        }
    }
}

/// what a circuit with a freed constant would accept: a tax one below its floor whose amount has digit 16 set, and one whose
/// row closes with a last carry of -1. The digits above 15 and the last carry are constants, so both are refused
#[test]
fn no_digit_above_15_and_no_end_carry() {
    let mut t = Tax::new(PoolName::NoteOutTax, false, Mds);
    assert!(hooked(&build(&t, Lie::None), None), "the control");
    t.amounts[1] = 99;
    let fx = build(&t, Lie::None);
    assert!(!hooked(&fx, Some(Cheat::TaxHighDigit)), "TaxHighDigit");
    assert!(!hooked(&fx, Some(Cheat::TaxEndCarry)), "TaxEndCarry");
}

/// C's copy is asked of the payee's leg of op 22 alone: a witness without it, or with one on op 17 or on another leg, is of another
/// shape
#[test]
fn a_witness_of_another_copy_is_refused() {
    for (n, second) in [
        (PoolName::NoteOutTax, false),
        (PoolName::NoteOutTaxAud2, true),
    ] {
        let fx = build(&Tax::new(n, false, Mds), Lie::None);
        assert_eq!(honest_run(&fx), Ok(()), "{n:?}: the control");
        for (leg, on) in [(0, !second), (1, true)] {
            let mut fx = build(&Tax::new(n, false, Mds), Lie::None);
            let Wit::NoteOutTax(w) = &mut fx.wit else {
                panic!("op 17 or 22")
            };
            w.legs[leg].e2_c = on.then(|| vec![0; 16]);
            assert_eq!(honest_run(&fx), Err("witness"), "{n:?} leg {leg}");
        }
    }
}

/// a digit of 16, a digit outside the field and a witness of another shape: refused by the prover, no panic
#[test]
fn a_malformed_witness_is_refused() {
    let t = Tax::new(PoolName::NoteOutTax, true, Mds);
    let edit = |f: &dyn Fn(&mut NoteOutTaxWit)| {
        let mut fx = build(&t, Lie::None);
        let Wit::NoteOutTax(w) = &mut fx.wit else {
            panic!("op 17")
        };
        f(w);
        fx
    };
    assert_eq!(honest_run(&edit(&|_| ())), Ok(()), "the control");
    // 1,009 = 0x3f1: the same amount with a digit of 17
    refused(
        "digit 17",
        &edit(&|w| w.legs[0].digits[..2].copy_from_slice(&[17, 14])),
        "witness",
    );
    let bad: [(&str, &dyn Fn(&mut NoteOutTaxWit)); 6] = [
        ("a digit of q", &|w| {
            w.legs[0].digits[0] = pqzh_ligero::fq::Q
        }),
        ("rho_w of q", &|w| w.rho_w[7] = Fq(pqzh_ligero::fq::Q)),
        ("a leg less", &|w| drop(w.legs.pop())),
        ("no copy", &|w| w.legs[1].e2_a = None),
        ("a short e2", &|w| drop(w.legs[1].e2.pop())),
        ("no group", &|w| w.groups.clear()),
    ];
    for (what, f) in bad {
        assert_eq!(honest_run(&edit(f)), Err("witness"), "{what}");
    }
}

/// PPX-0011: op 17's proof is none of op 11 under the pool id, and the reverse; and none of another shape or matrix
#[test]
fn a_proof_serves_its_own_relation() {
    let p = Params::proven();
    let tax = build(&Tax::new(PoolName::NoteOutTax, false, Mds), Lie::None);
    let f = Flags {
        a: false,
        c: false,
        l: false,
        u: false,
    };
    let out = honest(PoolName::NoteOut, f, Mds);
    let prove =
        |fx: &Fixture| rel::prove(fx.op, &fx.bytes(), &fx.wit, [3; 32], &p).expect("proves");
    let (a, b) = (prove(&tax), prove(&out));
    assert!(rel::verify(tax.op, &tax.bytes(), &a, &p));
    assert!(rel::verify(out.op, &out.bytes(), &b, &p));
    assert_eq!(out.op, OP_POOL_NOTE_OUT);
    assert!(!rel::verify(out.op, &out.bytes(), &a, &p));
    assert!(!rel::verify(tax.op, &tax.bytes(), &b, &p));
    assert!(!rel::verify(out.op, &tax.bytes(), &a, &p));
    let p2 = build(&Tax::new(PoolName::NoteOutTax, false, P2), Lie::None);
    assert!(!rel::verify(tax.op, &p2.bytes(), &a, &p));
    // ops 22 and 20, the same payments with C: no proof of one serves the other, under neither op byte
    let tax2 = build(&Tax::new(PoolName::NoteOutTaxAud2, false, Mds), Lie::None);
    let out2 = honest(PoolName::NoteOutAud2, f, Mds);
    let (a2, b2) = (prove(&tax2), prove(&out2));
    let all = [(&tax, &a), (&out, &b), (&tax2, &a2), (&out2, &b2)];
    for (i, (x, _)) in all.iter().enumerate() {
        for (j, (y, pf)) in all.iter().enumerate() {
            let st = x.bytes();
            assert_eq!(rel::verify(x.op, &st, pf, &p), i == j, "{i} {j}");
            assert!(
                i == j || !rel::verify(y.op, &st, pf, &p),
                "{i} {j}: op byte"
            );
        }
    }
}

/// SAU-0025: `U1` without C and `U0` with C have one circuit and one layout, the one auditor's key and copy in the same place, so only
/// the op byte, the tag and the id part them: a proof of either is none of the other, whose statement decodes
#[test]
fn one_auditors_proof_is_not_the_others() {
    let p = Params::proven();
    for (one, two, c) in [
        (PoolName::NoteOut, PoolName::NoteOutAud2, false),
        (
            PoolName::WithdrawHidden,
            PoolName::WithdrawHiddenAud2,
            false,
        ),
        (PoolName::WithdrawHidden, PoolName::WithdrawHiddenAud2, true),
    ] {
        let f = |u| Flags {
            a: false,
            c,
            l: false,
            u,
        };
        let (x, y) = (honest(one, f(true), Mds), honest(two, f(false), Mds));
        for (from, to) in [(&x, &y), (&y, &x)] {
            let (st, mut other) = (from.bytes(), to.bytes());
            assert_eq!(st.len(), other.len());
            let pf = rel::prove(from.op, &st, &from.wit, [3; 32], &p).expect("proves");
            assert!(rel::verify(from.op, &st, &pf, &p), "{one:?}: the control");
            other[64..].copy_from_slice(&st[64..]);
            assert!(pqz_stmt::pool::decode_pool(to.op, &other).is_ok());
            let what = format!("op {} C{} as op {}", from.op, c as u8, to.op);
            assert!(!rel::verify(to.op, &other, &pf, &p), "{what}");
            assert!(!rel::verify(to.op, &st, &pf, &p), "{what}: the op alone");
        }
    }
}

/// the check called directly with another number of legs than the block's: "witness", no index past the end and no answer over
/// missing legs (TM-X2-3)
#[test]
fn refusal_of_another_leg_count() {
    for name in [PoolName::NoteOutTax, PoolName::NoteOutTaxFee] {
        let fx = build(&Tax::new(name, false, Mds), Lie::None);
        let (Body::NoteOutTax(s), Wit::NoteOutTax(w)) = (&fx.stmt.body, &fx.wit) else {
            panic!("op 17")
        };
        assert_eq!(refusal(&s.block, w), None, "{name:?}: the control");
        for n in (0..=5).filter(|&n| n != w.legs.len()) {
            let mut x = w.clone();
            x.legs = w.legs.iter().cycle().take(n).cloned().collect();
            assert_eq!(refusal(&s.block, &x), Some("witness"), "{name:?}: {n} legs");
        }
    }
}

/// the shared rule table (PTX-0013) through the prover's own check, `w` the amounts' sum: every row without a public fee; then the
/// section `pool` (PPX §9.9), a candidate with the `w` it names; a split-search row is the builder's
#[test]
fn rule_table() {
    let j = parse(include_str!(
        "../../../../smartcontracts/vectors/tax/rule.json"
    ));
    let num = |s: &str| s.parse::<u128>().expect("a decimal");
    let word = |s: &str| -> [u8; 32] {
        std::array::from_fn(|i| u8::from_str_radix(&s[2 + 2 * i..4 + 2 * i], 16).unwrap())
    };
    let (mut read, mut skipped) = (0, vec![]);
    let shared = j.get("rows").arr().iter().chain(j.get("width").arr());
    let pool = j.get("pool").arr().iter();
    let pool = pool.filter(|r| r.get("kind").str() != "split-search");
    for (r, own) in shared.map(|r| (r, false)).chain(pool.map(|r| (r, true))) {
        let id = r.get("id").str();
        // a public fee is route (1)'s; a fee amount without the leg has no place in this witness
        let lost = r.get("F").str() != "0" && word(r.get("words").get("feePayee").str()) == [0; 32];
        if !own && (r.get("fee").str() != "0" || lost) {
            skipped.push(id);
            continue;
        }
        let w = r.get("words");
        let n = |k: &str| num(w.get(k).str()) as u64;
        let block = TaxBlock {
            payee: word(w.get("payee").str()),
            tax_account: word(w.get("taxAccount").str()),
            fee_payee: word(w.get("feePayee").str()),
            tax_rate_lo: n("taxRateLo"),
            tax_floor: n("taxFloor"),
            tax_rate_hi: n("taxRateHi"),
            tax_cap: n("taxCap"),
            min_amt: n("minAmt"),
            fee_rate_lo: n("feeRateLo"),
            fee_floor: n("feeFloor"),
            pay_id: word(w.get("payId").str()),
            env_hash: word(w.get("envHash").str()),
        };
        let amounts = ["N", "T", "F"].map(|k| num(r.get(k).str()));
        let name = if block.fee_leg() {
            PoolName::NoteOutTaxFee
        } else {
            PoolName::NoteOutTax
        };
        let fx = build(&Tax::new(name, false, Mds), Lie::None);
        let mut w17 = fx.wit.clone();
        let Wit::NoteOutTax(wit) = &mut w17 else {
            panic!("op 17")
        };
        wit.w = if own && r.get("kind").str() == "candidate" {
            num(r.get("w").str()) as u64
        } else {
            amounts.iter().sum::<u128>() as u64
        };
        for (l, &a) in wit.legs.iter_mut().zip(&amounts) {
            // an amount of 2^64 or more has a top digit above 15
            l.digits =
                std::array::from_fn(|i| (a >> (4 * i)) as u64 & if i < 15 { 15 } else { u64::MAX });
        }
        let got = refusal(&block, wit).unwrap_or("accept");
        assert_eq!(got, r.get("answer").str(), "{id}");
        read += 1;
        if own {
            continue;
        }
        wit.w ^= 1;
        let sum = refusal(&block, wit).unwrap_or("accept");
        let want = if got == "accept" { "POOL_TAX_SUM" } else { got };
        assert_eq!(sum, want, "{id}: w changed");
    }
    assert_eq!(
        (read, skipped),
        (
            54 + 12,
            vec![
                "T1 10 %, top, with a fee of 1",
                "F = 2^64 without a fee payee: the width first",
                "N = 2^64, F = 1 without a fee payee: the width first",
                "fee = 2^64"
            ]
        )
    );
}

/// the spike's measured counts at the default set, with the auditor and the Cauchy matrix: rows, constraint weights, statement
/// bytes
#[test]
fn counts() {
    let p = Params::proven();
    for (n, aud) in all() {
        for m in [Mds, P2] {
            let fx = build(&Tax::new(n, aud, m), Lie::None);
            let s = fx.bytes();
            let weights = rel::build(&fx.stmt, None, p.ell).unwrap().nweights();
            let rows = rel::rows_of(fx.op, &s, &p).unwrap();
            println!("{n:?} U{} {m:?}: {rows} rows, {} B", aud as u8, s.len());
            if cfg!(feature = "set-n2304-kmax4096") && aud && m == Mds && !n.aud2() {
                let want = match n {
                    PoolName::NoteOutTax => (63, 7_549, 74_928),
                    PoolName::NoteOutTaxFee => (64, 7_655, 93_616),
                    _ => (121, 14_571, 112_048),
                };
                assert_eq!((rows, weights, s.len()), want, "{n:?}");
            }
        }
    }
}
