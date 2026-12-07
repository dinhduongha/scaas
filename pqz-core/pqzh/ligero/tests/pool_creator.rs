// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `CREATOR` (`C1`) on op 9 (pqz-pool L0 Task 11, PQP-0033, core §7.3): the kept and passed changes and a `β = 1`
//! note's successor accepted; per constraint a cheat the real verifier refuses, every other constraint met as it
//! reads at the cheat's values (the four flag constraints, controller call 231; the `H_8` chain and its first-pass
//! salt; the memo pad's salt and nullifier; the `C1` nullifier; the key chain under `C1`). Each cheat's mutant
//! (`POOL_TASK=11`) is killed by it. UNAUDITED.
#![cfg(feature = "test-hooks")]

use pqzh_ligero::fq::Fq;
use pqzh_ligero::pool as h;
use pqzh_ligero::pool::fixture::creator::*;
use pqzh_ligero::pool::hooks::Cheat;
use pqzh_ligero::pool::rel;
use pqzh_ligero::Params;

/// the honest prover's proof, verified
fn honest(beta: u64, passed: bool) -> bool {
    let (stmt, wit, _) = fixture(beta, passed, None, T::Honest);
    let p = Params::proven();
    let pf = rel::prove(OP, &stmt, &wit, [3; 32], &p).expect("the honest prover");
    assert!((1..=h::max_proof_len_of(OP, &stmt).unwrap()).contains(&pf.len()));
    rel::verify(OP, &stmt, &pf, &p)
}

/// a cheat's proof (no prover check) refused by the real verifier
fn refused(beta: u64, passed: bool, cheat: Option<Cheat>, t: T) -> bool {
    let (stmt, wit, _) = fixture(beta, passed, cheat, t);
    let p = Params::proven();
    let pf = rel::prove_cheat(OP, &stmt, &wit, [3; 32], &p, cheat).expect("proves");
    !rel::verify(OP, &stmt, &pf, &p)
}

#[test]
fn kept() {
    assert!(honest(0, false));
}

#[test]
fn passed() {
    assert!(honest(0, true));
}

/// a `β = 1` note's change keeps its owner, `β′ = 1`, `ρ′ = H_8(ρ)` under bare `π`
#[test]
fn beta1_keeps_owner() {
    assert!(honest(1, false));
}

/// `β = 2`, `x = 0`, `β′ = 2` (so `ρ′ = H_8(ρ)`): only `β`'s boolean check is broken
#[test]
fn cheat_beta_not_boolean() {
    assert!(refused(2, false, None, T::Honest));
}

/// a `β = 0` note's kept change with `x = 2`, `β′ = 2`, `ρ′ = H_8(ρ; π + 2 salt)`: only `x`'s boolean check
#[test]
fn cheat_x_not_boolean() {
    assert!(refused(0, false, Some(Cheat::X2), T::Honest));
}

/// a `β = 0` note's kept change, `x = 0`, the output leaf with `β′ = 1` (`ρ′ = H_8(ρ)`): only `β′ = β + x`
#[test]
fn cheat_beta_prime_flag() {
    assert!(refused(0, false, Some(Cheat::BetaPrimeFlag), T::Honest));
}

/// a `β = 1` note's kept change (`x = 0`, `β′ = 1`, the chained `ρ′`) to another owner: only `a′ = a` at `x = 0`
#[test]
fn cheat_passed_twice() {
    assert!(refused(1, false, Some(Cheat::KeptOwner), T::Honest));
}

/// a `β = 1` note's change built as a pass (`x = 1`, `a′ ≠ a`, `β′ = 2`, the passed `ρ′`): only `x β = 0`
#[test]
fn cheat_second_pass() {
    assert!(refused(1, true, None, T::Honest));
}

#[test]
fn cheat_rho_next() {
    assert!(refused(0, true, Some(Cheat::RhoNext), T::Honest));
}

/// a first pass under a nonzero salt: `ρ′` is `H_8(ρ)` under `π` with the salt's two words added to words 0, 1
/// (PQP-0011's tag 8), computed here apart from the fixture (Codex W-5, controller call 177)
#[test]
fn first_pass_salt_row() {
    let (stmt, wit, rho2) = fixture(0, true, None, T::Honest);
    let (pi, rho) = (pi(), w8("rho"));
    let mut d = pi;
    d[0] += Fq(SALT[0]);
    d[1] += Fq(SALT[1]);
    assert_eq!(rho2, h::sponge(M, 8, &d, &rho));
    assert_ne!(rho2, h::sponge(M, 8, &pi, &rho), "the salt moves it");
    let p = Params::proven();
    let pf = rel::prove(OP, &stmt, &wit, [3; 32], &p).expect("the honest prover");
    assert!((1..=h::max_proof_len_of(OP, &stmt).unwrap()).contains(&pf.len()));
    assert!(rel::verify(OP, &stmt, &pf, &p));
}

/// the same pass with `ρ′` under bare `π` (Codex V-8)
#[test]
fn cheat_first_pass_bare_pi() {
    assert!(refused(0, true, Some(Cheat::H8BarePi), T::Honest));
}

#[test]
fn cheat_vmemo_pad() {
    assert!(refused(0, false, None, T::MemoOtherSalt));
}

#[test]
fn cheat_pad_bare_pi() {
    assert!(refused(0, false, None, T::MemoBarePi));
}

#[test]
fn cheat_pad_domain() {
    assert!(refused(0, false, Some(Cheat::PadNf), T::MemoOtherNf));
}

/// the `LINEAGE` nullifier in a `C1` statement (Fable FP-3)
#[test]
fn cheat_nf_creator_uses_nk() {
    assert!(refused(0, false, None, T::NfLineage));
}

#[test]
fn cheat_c1_ak() {
    assert!(refused(1, false, Some(Cheat::Ak), T::Honest));
}

#[test]
fn cheat_c1_ivk() {
    assert!(refused(1, false, Some(Cheat::Ivk), T::Honest));
}

#[test]
fn cheat_c1_addr() {
    assert!(refused(1, false, Some(Cheat::Addr), T::Honest));
}
