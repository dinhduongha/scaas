// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool constraint builder (pqz-pool L0 Task 8, PQP-0052) on the crate's generic Ligero: the permutation gadget
//! against the reference, the range's bound, the layouts of the build and PQH-4's class on a pool circuit. UNAUDITED.
#![cfg(feature = "test-hooks")]

use pqzh_ligero::fq::{Fq, Q};
use pqzh_ligero::ligero::{prove_circuit, prove_circuit_cheat, verify_circuit, Cheat};
use pqzh_ligero::pool::cs::{Layout, NoVal, Val, B, RANGE_OVERFLOW, V};
use pqzh_ligero::pool::{permute, PoolMatrix};
use pqzh_ligero::transcript::Seed;
use pqzh_ligero::Params;

const OP: u8 = 9;
const STMT: &[u8] = b"a pool circuit";

fn ok(b: &B) -> bool {
    let p = Params::proven();
    let pf = prove_circuit(
        &b.circuit(),
        Seed::Pool,
        OP,
        STMT,
        b.rows(),
        [3; 32],
        &p,
        true,
    )
    .expect("proves");
    verify_circuit(&b.circuit(), Seed::Pool, OP, STMT, &pf, &p)
        .expect("memory")
        .is_none()
}

/// a proof made without the prover's checks (a cheat witness), and the verifier's verdict on it
fn cheat_ok(b: &B) -> bool {
    let p = Params::proven();
    let pf = prove_circuit(
        &b.circuit(),
        Seed::Pool,
        OP,
        STMT,
        b.rows(),
        [3; 32],
        &p,
        false,
    )
    .expect("proves");
    verify_circuit(&b.circuit(), Seed::Pool, OP, STMT, &pf, &p)
        .expect("memory")
        .is_none()
}

#[test]
fn perm_gadget_matches_reference() {
    let ell = Params::proven().ell;
    for m in [PoolMatrix::Mds, PoolMatrix::P2] {
        let st: [Fq; 16] = std::array::from_fn(|i| Fq((i as u64 * 0x1234_5678_9abc + 77) % Q));
        let mut want = st;
        permute(m, &mut want);
        let mut b = B::new(ell, Layout::L3);
        let x: [V; 16] = std::array::from_fn(|i| b.free(st[i]));
        let y = b.perm(m, x);
        for i in 0..16 {
            assert_eq!(y[i].v, want[i], "{m:?} word {i}");
            b.eq_pub(&y[i], want[i]);
        }
        b.check().expect("honest");
        assert!(ok(&b), "{m:?}");
    }
}

/// a builder that carries the witness keeps the generic permutation when every input is a constant (owner
/// 2026-12-09: only the verifier's values-free pass takes the constants path): the outputs' values are the
/// reference's, the witness satisfies the circuit and its proof verifies
#[test]
fn perm_of_constants_keeps_values() {
    let ell = Params::proven().ell;
    for m in [PoolMatrix::Mds, PoolMatrix::P2] {
        let st: [Fq; 16] = std::array::from_fn(|i| Fq((i as u64 * 0x9e37_79b9_7f4a + 5) % Q));
        let mut want = st;
        permute(m, &mut want);
        let mut b = B::new(ell, Layout::L3);
        let y = b.perm(m, std::array::from_fn(|i| V::konst(st[i])));
        for i in 0..16 {
            assert_eq!(y[i].v, want[i], "constants, {m:?} word {i}");
            b.eq_pub(&y[i], want[i]);
        }
        b.check().expect("honest");
        assert!(ok(&b), "constants, {m:?}");
    }
}

fn range_circuit(x: u64, honest: bool) -> B {
    let mut b = B::new(Params::proven().ell, Layout::L3);
    b.honest = honest;
    let v = b.free(Fq(x));
    b.range(&v, 32);
    b
}

/// `a² + b² + c² + d² = n`, the largest `a` with a three-square rest first
fn four_squares(n: u64) -> [i64; 4] {
    let mut a = n.isqrt();
    loop {
        let r = n - a * a;
        for b in 0..=r.isqrt() {
            for c in b..=(r - b * b).isqrt() {
                let d2 = r - b * b - c * c;
                if d2.isqrt().pow(2) == d2 {
                    return [a, b, c, d2.isqrt()].map(|x| x as i64);
                }
            }
        }
        a -= 1;
    }
}

#[test]
fn range_refuses_2_pow_32() {
    let x = four_squares(Q);
    assert_eq!(x.iter().map(|&x| (x * x) as u64).sum::<u64>(), Q);
    let control = range_circuit((1 << 32) - 1, true);
    control.check().expect("2^32 - 1 in range");
    assert!(ok(&control), "2^32 - 1 accepted");
    // the honest builder's diagnostic at the concrete boundary (code review round 3 D-5), a big group's value too
    let long = || {
        let mut b = B::new(Params::proven().ell, Layout::L3);
        b.long(&vec![2; b.ell], 1);
        b
    };
    // a full row out of range whose norm slack is in range (final review A-6): four squares summing to q
    let long_in_norm = || {
        let mut b = B::new(Params::proven().ell, Layout::L3);
        let mut x = four_squares(Q).to_vec();
        x.resize(b.ell, 0);
        b.long(&x, 1);
        b
    };
    type Boundary = fn(&B);
    let boundaries: [(&str, Boundary); 2] = [
        ("check", |b| drop(b.check())),
        ("circuit", |b| drop(b.circuit())),
    ];
    for (name, f) in boundaries {
        f(&control);
        for b in [range_circuit(1 << 32, true), long(), long_in_norm()] {
            let msg = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&b)))
                .err()
                .and_then(|e| e.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            assert!(
                msg.contains(RANGE_OVERFLOW),
                "the honest builder's {name}: {msg:?}"
            );
        }
    }
    let cheat = range_circuit(1 << 32, false);
    assert!(cheat.check().is_err());
    assert!(!cheat_ok(&cheat), "2^32 refused");
}

/// Code review round 3 D-5: an out-of-range value unwinds no generic builder code, so a gadget generic over the value
/// type that catches an unwind reads the same outcome from a witness and from the values-free pass: a sparse range and
/// a big group's, each beside the value in range (the control)
#[test]
fn an_out_of_range_value_unwinds_no_generic_code() {
    fn unwinds<X: Val>(x: i64, long: bool) -> bool {
        std::panic::catch_unwind(|| {
            let ell = Params::proven().ell;
            let mut b: B<X> = B::new(ell, Layout::L3);
            if long {
                // one full row; the bound 1's range is [-2, 2)
                b.long(&vec![x; ell], 1);
            } else {
                let v = b.free(Fq(x as u64));
                b.range(&v, 1);
            }
        })
        .is_err()
    }
    for long in [false, true] {
        for x in [0, 2] {
            assert!(!unwinds::<NoVal>(x, long), "the pass: {x}, long {long}");
            assert!(
                !unwinds::<Fq>(x, long),
                "generic builder code reads the witness value {x} by a panic, long {long}"
            );
        }
    }
}

#[test]
fn layout_l3_only_in_release() {
    #[cfg(not(feature = "pool-layouts"))]
    assert_eq!(Layout::all(), &[Layout::L3]);
    #[cfg(feature = "pool-layouts")]
    assert_eq!(Layout::all().len(), 4);
}

/// PQH-4's class on a pool circuit (early audit 2026-12-02; AGENTS.md "check the same class everywhere"): a statement
/// whose first linear constraint is off by one, proved with the honest witness and a `u_lin` summing to 1 over `H_k`,
/// is refused; the control, the honest statement, is accepted
#[test]
fn pool_compensated_blind_refused() {
    let mk = |off: u64| {
        let mut b = B::new(Params::proven().ell, Layout::L3);
        let x = b.free(Fq(5));
        b.eq_pub(&x, Fq(5 + off));
        b
    };
    let p = Params::proven();
    let honest = mk(0);
    assert!(ok(&honest), "control");
    let bad = mk(1);
    let pf = prove_circuit_cheat(
        &bad.circuit(),
        Seed::Pool,
        OP,
        STMT,
        bad.rows(),
        [3; 32],
        &p,
        Cheat::CompensatedBlind,
    )
    .expect("proves");
    assert!(
        verify_circuit(&bad.circuit(), Seed::Pool, OP, STMT, &pf, &p)
            .expect("memory")
            .is_some()
    );
}
