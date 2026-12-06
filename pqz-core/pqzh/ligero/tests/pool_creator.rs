// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `CREATOR` (`C1`) on op 9 (pqz-pool L0 Task 11, PQP-33, core §7.3): the kept and passed changes and a `β = 1`
//! note's successor accepted; per constraint a cheat the real verifier refuses, every other constraint met as it
//! reads at the cheat's values (the four flag constraints, controller call 231; the `H_8` chain and its first-pass
//! salt; the memo pad's salt and nullifier; the `C1` nullifier; the key chain under `C1`). Each cheat's mutant
//! (`POOL_TASK=11`) is killed by it. UNAUDITED.
#![cfg(feature = "test-hooks")]

use pqz_stmt::pool::{
    op_tag, Amount, Body, Flags, Header, PoolName, PoolStmt, Withdraw, PQZH_POOL_ID_MDS,
};
use pqzh_ligero::fq::Fq;
use pqzh_ligero::pool::hooks::Cheat;
use pqzh_ligero::pool::rel::{self, ChangeWit, Keys, Wit, WithdrawWit};
use pqzh_ligero::pool::{self as h, PoolMatrix, D8, DEPTH};
use pqzh_ligero::Params;

const OP: u8 = 9;
const M32: u64 = 0xffff_ffff;
const M: PoolMatrix = PoolMatrix::Mds;
const SALT: [u64; 2] = [0x01_2345_6789, 0x0f_edcb_a987]; // each word < q at every set (q >= 2^42 - 215)
const IDX: u32 = 0x0123_4567;
const V_NOTE: u64 = 1_000_000_007_123;
const AMOUNT: u64 = 400_000_000_000;
const FEE: u64 = 12_345;

fn w8(s: &str) -> D8 {
    h::expand(s.as_bytes(), 8).try_into().unwrap()
}

fn bump(x: &D8) -> D8 {
    let mut y = *x;
    y[0] += Fq::ONE;
    y
}

fn words(x: &D8) -> [u64; 8] {
    x.map(|f| f.0)
}

fn pi() -> h::Dom {
    h::pool_dom(&[7; 32], &[0x11; 20])
}

fn salt() -> [Fq; 2] {
    SALT.map(Fq)
}

/// a statement change made here (the intact circuit refuses the statement)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum T {
    Honest,
    /// the `LINEAGE` nullifier `C_10(ρ, nk)` in a `C1` statement
    NfLineage,
    /// the memo padded under another salt
    MemoOtherSalt,
    /// the memo padded under bare `π`
    MemoBarePi,
    /// the memo padded over the nullifier of the next index
    MemoOtherNf,
}

/// the statement, the witness and the change's `ρ′` of a `C1` withdraw of a note with flag `beta`, its change
/// `passed` or kept, under `cheat`'s values and the statement change `t`
fn fixture(beta: u64, passed: bool, cheat: Option<Cheat>, t: T) -> (Vec<u8>, Wit, D8) {
    let pi = pi();
    let z6 = [Fq::ZERO; 6];
    let on = |x: Cheat| cheat == Some(x);
    let keys = Keys {
        ask: w8("ask"),
        nk: w8("nk"),
        d_k: w8("d_k"),
    };
    let (rho, rho2_free, payee) = (w8("rho"), w8("rho2"), w8("payee"));
    let label = h::sponge(M, h::TAG_LABEL, &pi, &[Fq(4242)]);
    let mut o = keys.o(M);
    if on(Cheat::Ivk) {
        o = bump(&o);
    }
    let mut a = h::tcompress(M, h::TAG_ADDR, &z6, &o, &keys.d_k);
    if on(Cheat::Addr) {
        a = bump(&a);
    }
    let leaf = |v: u64, beta: u64, p: &D8| {
        let msg: Vec<Fq> = [Fq(v & M32), Fq(v >> 32), Fq(beta)]
            .into_iter()
            .chain(label)
            .chain(*p)
            .collect();
        h::sponge(M, h::TAG_LEAF, &pi, &msg)
    };
    let p = h::tcompress(M, h::TAG_PRE, &pi, &a, &rho);
    let path: [D8; DEPTH] = std::array::from_fn(|i| w8(&format!("path{i}")));
    let root = h::root_of(M, &leaf(V_NOTE, beta, &p), IDX, &path);
    let nf = h::sponge(M, h::TAG_NF, &h::nf_dom(&pi, IDX), &rho);
    let nf_stmt = if t == T::NfLineage {
        h::nf_lineage(M, &pi, IDX, &keys.nk, &rho)
    } else {
        nf
    };
    // the change: x, β′ = β + x, a′, ρ′
    let x = if on(Cheat::X2) { 2 } else { u64::from(passed) };
    let beta2 = beta + x + u64::from(on(Cheat::BetaPrimeFlag));
    let a2 = if passed {
        payee
    } else if on(Cheat::KeptOwner) {
        bump(&a)
    } else {
        a
    };
    let s = salt();
    let mut hd = pi;
    hd[0] += Fq(x) * s[0];
    hd[1] += Fq(x) * s[1];
    let mut rho2 = if beta2 == 0 {
        rho2_free
    } else {
        h::sponge(M, h::TAG_RHO_NEXT, &hd, &rho)
    };
    if on(Cheat::RhoNext) {
        rho2 = bump(&rho2);
    }
    if on(Cheat::H8BarePi) {
        rho2 = h::sponge(M, h::TAG_RHO_NEXT, &pi, &rho);
    }
    let change_v = V_NOTE - AMOUNT - FEE;
    let p2 = h::tcompress(M, h::TAG_PRE, &pi, &a2, &rho2);
    let change_leaf = leaf(change_v, beta2, &p2);
    // the memo
    let (pad_salt, pad_nf) = match t {
        T::MemoOtherSalt => ([s[0] + Fq::ONE, s[1]], nf),
        T::MemoBarePi => ([Fq::ZERO; 2], nf),
        T::MemoOtherNf => (s, h::sponge(M, h::TAG_NF, &h::nf_dom(&pi, IDX + 1), &rho)),
        _ => (s, nf),
    };
    let pad = h::tcompress(M, h::TAG_PAD, &h::pad_dom(&pi, pad_salt), &rho2, &pad_nf);
    let memo = [
        (Fq(change_v & M32) + pad[0]).0,
        (Fq(change_v >> 32) + pad[1]).0,
    ];
    let body = Withdraw {
        pi: pi.map(|f| f.0),
        root: words(&root),
        asp_root: None,
        nf: words(&nf_stmt),
        change_leaf: words(&change_leaf),
        v_memo_salt: Some((memo, SALT)),
        amount: Amount::Public(AMOUNT),
        fee: FEE,
        link: None,
    };
    let f = Flags {
        a: false,
        c: true,
        l: false,
        u: false,
    };
    let stmt = PoolStmt {
        header: Header {
            op_tag: op_tag(PoolName::Withdraw, f),
            psid: PQZH_POOL_ID_MDS,
            chain_id: [1; 32],
            token: [0x11; 20],
            chain_uid: [7; 32],
            ctx: [9; 32],
        },
        body: Body::Withdraw(body),
    }
    .encode()
    .expect("a canonical statement");
    let wit = WithdrawWit {
        keys,
        rho,
        v: V_NOTE,
        beta,
        label,
        idx: IDX,
        path,
        asp: None,
        change_v,
        change: if passed {
            ChangeWit::Passed { a2: payee }
        } else {
            ChangeWit::Kept { rho2: rho2_free }
        },
        link: None,
        cw: None,
        out: None,
    };
    (stmt, Wit::Withdraw(wit), rho2)
}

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
/// (PQP-11's tag 8), computed here apart from the fixture (Codex W-5, controller call 177)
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
