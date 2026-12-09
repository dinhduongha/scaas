// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool constraint builder (pqz-pool L0 Task 8, PQP-0052) on the crate's generic Ligero: the permutation gadget
//! against the reference, the range's bound, the layouts of the build and PQH-4's class on a pool circuit. UNAUDITED.
#![cfg(feature = "test-hooks")]

use pqzh_ligero::fq::{Fq, Q};
use pqzh_ligero::ligero::{prove_circuit, prove_circuit_cheat, verify_circuit, Cheat};
use pqzh_ligero::pool::cs::{Layout, B, RANGE_OVERFLOW, V};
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

#[test]
fn range_refuses_2_pow_32() {
    let control = range_circuit((1 << 32) - 1, true);
    control.check().expect("2^32 - 1 in range");
    assert!(ok(&control), "2^32 - 1 accepted");
    let honest = std::panic::catch_unwind(|| range_circuit(1 << 32, true));
    let msg = honest
        .err()
        .and_then(|e| e.downcast_ref::<String>().cloned())
        .unwrap_or_default();
    assert!(msg.contains(RANGE_OVERFLOW), "the honest builder: {msg:?}");
    let cheat = range_circuit(1 << 32, false);
    assert!(cheat.check().is_err());
    assert!(!cheat_ok(&cheat), "2^32 refused");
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
