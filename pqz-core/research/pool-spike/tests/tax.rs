// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `R_NOTE_OUT_TAX`'s rows (src/tax.rs): every tax and fee mode proved and verified at its bounds, and per new row one
//! witness that breaks that row alone, refused by the verifier.
use pool_spike::tax::{build, fixture, prove, verify, FeeRows, Form, Lie, TaxRows, Words, PPM};
use pqzh_ligero::ligero::Why;
use pqzh_ligero::Params;

const TWO: &[usize] = &[2];
const ONE_GROUP: &[usize] = &[3];
const TWO_GROUPS: &[usize] = &[2, 1];
const NET: u64 = 0x0012_3456_789a;
const MAX: u64 = u64::MAX;

/// `T1` at `rate`
fn t1(rate: u64) -> Words {
    Words {
        rate_lo: rate,
        rate_hi: rate,
        min_amt: 1_000,
        ..Words::default()
    }
}

fn holds(f: Form, q: Words, a: &[u64], lie: Lie) -> bool {
    let (s, w) = fixture(f, q, a, lie);
    build(&s, Some(&w), Params::proven().ell).check().is_ok()
}

/// the witness satisfies the circuit, and its proof verifies
fn accepted(f: Form, q: Words, a: &[u64]) {
    let (s, w) = fixture(f, q, a, Lie::None);
    assert!(holds(f, q, a, Lie::None), "{q:?} {a:?}");
    assert_eq!(verify(&s, &prove(&s, &w)), None, "{q:?} {a:?}");
}

/// the witness breaks the circuit, and the verifier refuses a proof made without the prover's check
fn refused(f: Form, q: Words, a: &[u64], lie: Lie) {
    let (s, w) = fixture(f, q, a, lie);
    assert!(!holds(f, q, a, lie), "{q:?} {a:?} {lie:?}");
    assert_eq!(
        verify(&s, &prove(&s, &w)),
        Some(Why::LinearSum),
        "{q:?} {a:?} {lie:?}"
    );
}

/// every mode at its bounds: the witness check (no proof), and one unit outside
#[test]
fn modes_at_their_bounds() {
    let f = Form::new(TWO, true);
    let ok = |q, n, t| holds(f, q, &[n, t], Lie::None);
    for n in [1_000, 1_009, 12_345, NET, MAX / 2] {
        for rate in [0, 1, 80_000, 100_000, PPM] {
            let t = (u128::from(rate) * u128::from(n) / u128::from(PPM)) as u64;
            assert!(ok(t1(rate), n, t), "T1 {rate} {n}");
            assert!(!ok(t1(rate), n, t + 1), "T1 over {rate} {n}");
            assert!(t == 0 || !ok(t1(rate), n, t - 1), "T1 under {rate} {n}");
        }
        let t2 = Words {
            rate_hi: 100_000,
            ..t1(80_000)
        };
        let (lo, hi) = (n / 100 * 8 + n % 100 * 8 / 100, n / 10);
        assert!(ok(t2, n, lo) && ok(t2, n, hi) && !ok(t2, n, lo - 1) && !ok(t2, n, hi + 1));
        let open = Words {
            rate_hi: PPM,
            cap: MAX,
            ..t2
        };
        assert!(ok(open, n, lo) && ok(open, n, MAX / 2) && !ok(open, n, lo - 1));
        let t3 = Words {
            rate_lo: 0,
            floor: 777,
            ..open
        };
        assert!(ok(t3, n, 777) && ok(t3, n, MAX / 2) && !ok(t3, n, 776));
        assert!(!ok(
            Words {
                min_amt: n + 1,
                ..t1(0)
            },
            n,
            0
        ));
    }
}

/// a relation with one mode's rows only agrees with the general one on that mode
#[test]
fn single_mode_rows() {
    let form = |tax, fee| Form {
        tax,
        fee,
        ..Form::new(ONE_GROUP, true)
    };
    let q = Words {
        floor: 777,
        fee_floor: 55,
        ..t1(100_000)
    };
    let ok = |f, t, x| holds(f, q, &[NET, t, x], Lie::None);
    let t = NET / 10;
    let f = form(TaxRows::Exact, FeeRows::Floor);
    assert!(ok(f, t, 55) && !ok(f, t - 1, 55) && !ok(f, t + 1, 55) && !ok(f, t, 54));
    let f = form(TaxRows::Floor, FeeRows::Floor);
    assert!(ok(f, 777, 55) && !ok(f, 776, 55));
    let f = form(TaxRows::Lower, FeeRows::Floor);
    assert!(ok(f, t + 777, 55) && !ok(f, t + 776, 55));
}

#[test]
fn proofs_two_legs() {
    let f = Form::new(TWO, true);
    let q = t1(100_000);
    let t = NET / 10;
    accepted(f, q, &[NET, t]);
    // T2 with and without its upper bound, T3: the same circuit under other words
    let t2 = |rate_hi, cap| Words {
        rate_lo: 80_000,
        rate_hi,
        cap,
        ..q
    };
    let t3 = Words {
        rate_lo: 0,
        floor: 777,
        ..t2(PPM, MAX)
    };
    for (q, t, under) in [
        (t2(100_000, 0), NET / 11, NET / 13),
        (t2(PPM, MAX), 2 * NET, NET / 13),
        (t3, 777, 776),
    ] {
        accepted(f, q, &[NET, t]);
        refused(f, q, &[NET, under], Lie::None);
    }
    refused(f, q, &[NET, t - 1], Lie::None); // row L: an underpaid tax
    refused(f, q, &[NET, t + 1], Lie::None); // row U
    let m = Words {
        min_amt: NET + 1,
        ..q
    };
    refused(f, m, &[NET, t], Lie::None); // row M
    refused(f, q, &[NET, t], Lie::Sum); // the sum
    refused(f, q, &[NET, t], Lie::Leg(1)); // the tax leg's ciphertext
    refused(f, q, &[NET, t], Lie::Copy(1)); // its auditor copy

    // the cause: without its row each of the three witnesses satisfies the rest
    let no = |tax, min| Form { tax, min, ..f };
    assert!(holds(no(TaxRows::None, true), q, &[NET, t - 1], Lie::None));
    assert!(holds(no(TaxRows::Lower, true), q, &[NET, t + 1], Lie::None));
    assert!(holds(no(TaxRows::General, false), m, &[NET, t], Lie::None));
}

#[test]
fn proofs_fee_leg() {
    let t = NET / 10;
    let c = Words {
        fee_floor: 5_000,
        ..t1(100_000)
    };
    let d = Words {
        fee_rate: 10_000,
        ..t1(100_000)
    };
    for g in [ONE_GROUP, TWO_GROUPS] {
        let f = Form::new(g, true);
        for (q, fee) in [(c, 5_000), (d, NET / 100)] {
            accepted(f, q, &[NET, t, fee]);
            refused(f, q, &[NET, t, fee - 1], Lie::None); // row F, both floors
            let open = Form {
                fee: FeeRows::None,
                ..f
            };
            assert!(holds(open, q, &[NET, t, fee - 1], Lie::None));
        }
        refused(f, c, &[NET, t, 5_000], Lie::Leg(2));
        refused(f, c, &[NET, t, 5_000], Lie::U(g.len() - 1));
    }
}
