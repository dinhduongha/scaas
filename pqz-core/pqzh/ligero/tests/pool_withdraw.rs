// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Op 9, `WITHDRAW` and `WITHDRAW-COMMIT` (step A) under `LINEAGE` (`C0`), with association and link (pqz-pool L0
//! Task 10, core §7.3): positives at `A0/A1 × L0/L1`, the largest carry, and per constraint a cheat the real verifier
//! refuses (the statement and the witness computed here from `pool::hash`'s reference, the cheat's value placed by its
//! hook or carried by the statement). Each cheat's mutant (runs/2026-12-02-pqz-pool-l0-l1-mutants.py, `POOL_TASK=10`)
//! is killed by it. UNAUDITED.
#![cfg(feature = "test-hooks")]

use pqz_stmt::pool::{decode_pool, PQZH_POOL_ID_P2};
use pqz_stmt::pool::{
    op_tag, Amount, Body, Flags, Header, PoolName, PoolStmt, Withdraw, PQZH_POOL_ID_MDS,
};
use pqzh_ligero::fq::{Fq, Q};
use pqzh_ligero::pool::hooks::Cheat;
use pqzh_ligero::pool::rel::{self, ChangeWit, Keys, Wit, WithdrawWit};
use pqzh_ligero::pool::{self as h, PoolMatrix, D8, DEPTH};
use pqzh_ligero::Params;

const OP: u8 = 9;
const M32: u64 = 0xffff_ffff;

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

fn sibs(tag: &str) -> [D8; DEPTH] {
    std::array::from_fn(|i| w8(&format!("{tag}{i}")))
}

/// what a case varies: step A or the public amount, `A`, `L`, the matrix
#[derive(Clone, Copy, Debug)]
struct Case {
    step_a: bool,
    a: bool,
    l: bool,
    m: PoolMatrix,
}

/// the amounts: `amount` (or step A's `w`), `fee`, `feeB` (step A), `feeL` (`L1`), the change; `v` their sum
#[derive(Clone, Copy, Debug)]
struct Amounts {
    w: u64,
    fee: u64,
    fee_b: u64,
    fee_l: u64,
    change: u64,
}

impl Amounts {
    fn of(c: Case) -> Amounts {
        Amounts {
            w: 400_000_000_000,
            fee: 12_345,
            fee_b: if c.step_a { 777 } else { 0 },
            fee_l: if c.l { 99 } else { 0 },
            change: 600_000_123_456,
        }
    }
    fn v(&self) -> u64 {
        self.w + self.fee + self.fee_b + self.fee_l + self.change
    }
}

/// a statement change made here (no hook needed: the intact circuit refuses the statement)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum T {
    Honest,
    Root,
    AspRoot,
    AspRaw,
    Nf,
    Cw,
    LinkCommit,
}

const N_DEP: u32 = 4242;

/// the statement and the witness of case `c` with the cheat's values: `cheat` names the hook whose value the statement
/// follows (`v` overrides the spent value when the amounts do not sum)
fn fixture(c: Case, am: Amounts, v: u64, cheat: Option<Cheat>, t: T) -> (Vec<u8>, Wit) {
    let m = c.m;
    let pi = pi();
    let z6 = [Fq::ZERO; 6];
    let on = |x: Cheat| cheat == Some(x);
    let keys = Keys {
        ask: w8("ask"),
        nk: w8("nk"),
        d_k: w8("d_k"),
    };
    let (rho, rho2, rho_l, rho_w) = (w8("rho"), w8("rho2"), w8("rho_l"), w8("rho_w"));
    let label = h::sponge(m, h::TAG_LABEL, &pi, &[Fq(u64::from(N_DEP))]);
    let (idx, asp_idx) = (0x0123_4567u32, 0x89abu32);
    // the key chain as the hook leaves it
    let mut o = keys.o(m);
    if on(Cheat::Ivk) {
        o = bump(&o);
    }
    let mut a = h::tcompress(m, h::TAG_ADDR, &z6, &o, &keys.d_k);
    if on(Cheat::Addr) {
        a = bump(&a);
    }
    let mut p = h::tcompress(m, h::TAG_PRE, &pi, &a, &rho);
    if on(Cheat::SpentP) {
        p = bump(&p);
    }
    let leaf = |v: u64, beta: u64, p: &D8| {
        let msg: Vec<Fq> = [Fq(v & M32), Fq(v >> 32), Fq(beta)]
            .into_iter()
            .chain(label)
            .chain(*p)
            .collect();
        h::sponge(m, h::TAG_LEAF, &pi, &msg)
    };
    let cm = leaf(v, 0, &p);
    let path = sibs("path");
    let mut root = h::root_of(m, &cm, idx, &path);
    let nk_nf = if on(Cheat::NfNk) {
        bump(&keys.nk)
    } else {
        keys.nk
    };
    let nf_idx = if on(Cheat::NfIdx) { idx + 1 } else { idx };
    let mut nf = h::nf_lineage(m, &pi, nf_idx, &nk_nf, &rho);
    let asp_path = sibs("asp");
    let asp_leaf = if t == T::AspRaw {
        label
    } else {
        h::sponge(m, h::TAG_ASP, &pi, &label)
    };
    let mut asp_root = if on(Cheat::AspBit) {
        root_sel(m, &asp_leaf, asp_idx, &asp_path, Fq(2))
    } else {
        h::root_of(m, &asp_leaf, asp_idx, &asp_path)
    };
    let mut cw = h::sponge(
        m,
        h::TAG_CW,
        &pi,
        &[&[Fq(am.w & M32), Fq(am.w >> 32)][..], &rho_w].concat(),
    );
    let n = if on(Cheat::LinkLabel) {
        N_DEP + 1
    } else {
        N_DEP
    };
    let mut lc = h::tcompress(
        m,
        h::TAG_LINK,
        &pi,
        &rho_l,
        &std::array::from_fn(|i| if i == 0 { Fq(u64::from(n)) } else { Fq::ZERO }),
    );
    let a2 = if on(Cheat::Owner2) { bump(&a) } else { a };
    let mut p2 = h::tcompress(m, h::TAG_PRE, &pi, &a2, &rho2);
    if on(Cheat::ChangeP) {
        p2 = bump(&p2);
    }
    let change_leaf = leaf(am.change, u64::from(on(Cheat::BetaPrimeOne)), &p2);
    match t {
        T::Root => root = bump(&root),
        T::AspRoot => asp_root = bump(&asp_root),
        T::Nf => nf = bump(&nf),
        T::Cw => cw = bump(&cw),
        T::LinkCommit => lc = bump(&lc),
        T::Honest | T::AspRaw => {}
    }
    let body = Withdraw {
        pi: pi.map(|f| f.0),
        root: words(&root),
        asp_root: c.a.then(|| words(&asp_root)),
        nf: words(&nf),
        change_leaf: words(&change_leaf),
        v_memo_salt: None,
        amount: if c.step_a {
            Amount::Commit {
                cw: words(&cw),
                fee_b: am.fee_b,
            }
        } else {
            Amount::Public(am.w)
        },
        fee: am.fee,
        link: c.l.then(|| (words(&lc), am.fee_l)),
    };
    let name = if c.step_a {
        PoolName::WithdrawCommit
    } else {
        PoolName::Withdraw
    };
    let f = Flags {
        a: c.a,
        c: false,
        l: c.l,
        u: false,
    };
    let stmt = PoolStmt {
        header: Header {
            op_tag: op_tag(name, f),
            psid: if m == PoolMatrix::Mds {
                PQZH_POOL_ID_MDS
            } else {
                PQZH_POOL_ID_P2
            },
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
        v,
        beta: 0,
        label,
        idx,
        path,
        asp: c.a.then_some((asp_idx, asp_path)),
        change_v: am.change,
        change: ChangeWit::Kept { rho2 },
        link: c.l.then_some((N_DEP, rho_l)),
        cw: c.step_a.then_some((am.w, rho_w)),
        out: None,
    };
    (stmt, Wit::Withdraw(wit))
}

/// the root with level 0's selection `s` (a bit, or a cheat's other value), the levels above by `idx`'s bits
fn root_sel(m: PoolMatrix, leaf: &D8, idx: u32, path: &[D8; DEPTH], s: Fq) -> D8 {
    path.iter().enumerate().fold(*leaf, |cur, (i, sib)| {
        let s = if i == 0 {
            s
        } else {
            Fq(u64::from((idx >> i) & 1))
        };
        let l: D8 = std::array::from_fn(|j| cur[j] + s * (sib[j] - cur[j]));
        let r: D8 = std::array::from_fn(|j| sib[j] - s * (sib[j] - cur[j]));
        h::compress(m, &l, &r)
    })
}

fn honest(c: Case) -> bool {
    let am = Amounts::of(c);
    let (stmt, wit) = fixture(c, am, am.v(), None, T::Honest);
    let p = Params::proven();
    let pf = rel::prove(OP, &stmt, &wit, [3; 32], &p).expect("the honest prover");
    assert!((1..=h::max_proof_len_of(OP, &stmt).unwrap()).contains(&pf.len()));
    rel::verify(OP, &stmt, &pf, &p)
}

/// the verdict on a proof of the cheat (no prover check)
fn cheat_ok(c: Case, am: Amounts, v: u64, cheat: Option<Cheat>, t: T) -> bool {
    let (stmt, wit) = fixture(c, am, v, cheat, t);
    let p = Params::proven();
    let pf = rel::prove_cheat(OP, &stmt, &wit, [3; 32], &p, cheat).expect("proves");
    rel::verify(OP, &stmt, &pf, &p)
}

fn refused(c: Case, cheat: Option<Cheat>, t: T) -> bool {
    let am = Amounts::of(c);
    !cheat_ok(c, am, am.v(), cheat, t)
}

const PUB: Case = Case {
    step_a: false,
    a: true,
    l: true,
    m: PoolMatrix::Mds,
};
const STEP_A: Case = Case {
    step_a: true,
    a: true,
    l: true,
    m: PoolMatrix::Mds,
};

#[test]
fn positives() {
    for step_a in [false, true] {
        for a in [false, true] {
            for l in [false, true] {
                let c = Case {
                    step_a,
                    a,
                    l,
                    m: PoolMatrix::Mds,
                };
                assert!(honest(c), "{c:?}");
            }
        }
    }
    assert!(
        honest(Case {
            m: PoolMatrix::P2,
            ..STEP_A
        }),
        "P2"
    );
}

/// step A with the link: five addends, every low limb `2^32 - 1`, the carry 4
#[test]
fn carry_max_linked_step_a() {
    let am = Amounts {
        w: (1 << 32) + M32,
        fee: M32,
        fee_b: M32,
        fee_l: M32,
        change: (2 << 32) + M32,
    };
    assert_eq!(am.v(), (7 << 32) + (1 << 32) - 5);
    assert!(cheat_ok(STEP_A, am, am.v(), None, T::Honest));
}

#[test]
fn cheat_ak() {
    assert!(refused(PUB, Some(Cheat::Ak), T::Honest));
    assert!(refused(STEP_A, Some(Cheat::Ak), T::Honest));
}

#[test]
fn cheat_ivk() {
    assert!(refused(PUB, Some(Cheat::Ivk), T::Honest));
    assert!(refused(STEP_A, Some(Cheat::Ivk), T::Honest));
}

#[test]
fn cheat_addr() {
    assert!(refused(PUB, Some(Cheat::Addr), T::Honest));
    assert!(refused(STEP_A, Some(Cheat::Addr), T::Honest));
}

#[test]
fn cheat_nf_nk() {
    assert!(refused(PUB, Some(Cheat::NfNk), T::Honest));
    assert!(refused(STEP_A, Some(Cheat::NfNk), T::Honest));
}

#[test]
fn cheat_root() {
    assert!(refused(PUB, None, T::Root));
}

#[test]
fn cheat_asp_leaf_raw_label() {
    assert!(refused(PUB, None, T::AspRaw));
}

#[test]
fn cheat_asp_bit() {
    assert!(refused(PUB, Some(Cheat::AspBit), T::Honest));
}

#[test]
fn cheat_asp_root() {
    assert!(refused(PUB, None, T::AspRoot));
}

#[test]
fn cheat_nf() {
    assert!(refused(PUB, None, T::Nf));
}

#[test]
fn cheat_nf_free_idx() {
    assert!(refused(PUB, Some(Cheat::NfIdx), T::Honest));
}

#[test]
fn cheat_owner2() {
    assert!(refused(PUB, Some(Cheat::Owner2), T::Honest));
}

#[test]
fn cheat_beta_prime_one() {
    assert!(refused(PUB, Some(Cheat::BetaPrimeOne), T::Honest));
}

#[test]
fn cheat_change_p() {
    assert!(refused(PUB, Some(Cheat::ChangeP), T::Honest));
}

#[test]
fn cheat_spent_p() {
    assert!(refused(PUB, Some(Cheat::SpentP), T::Honest));
}

#[test]
fn cheat_link_label() {
    assert!(refused(PUB, Some(Cheat::LinkLabel), T::Honest));
}

#[test]
fn cheat_link_commit() {
    assert!(refused(PUB, None, T::LinkCommit));
}

#[test]
fn cheat_cw() {
    assert!(refused(STEP_A, None, T::Cw));
}

/// carry 5 at five addends: refused (a refusal-only row: the intact low-limb equation refuses it too; Codex W-4)
#[test]
fn cheat_carry_5() {
    assert!(refused(STEP_A, Some(Cheat::CarryM), T::Honest));
}

/// the spike's `carry_cheat` on this relation: withdraw `v + 1` from a note of `v`, the change `q - 1 - fee` in range
/// as two limbs; the conservation holds mod `q` only, with the carry a field element outside `[0, m)` (Codex X-6,
/// controller call 198)
#[test]
fn cheat_carry_field() {
    let c = Case {
        step_a: false,
        a: false,
        l: false,
        m: PoolMatrix::Mds,
    };
    let v = 1_000_000;
    let am = Amounts {
        w: v + 1,
        fee: 7,
        fee_b: 0,
        fee_l: 0,
        change: Q - 1 - 7,
    };
    assert_eq!(
        (am.w + am.fee + am.change) % Q,
        v % Q,
        "the conservation mod q"
    );
    assert!(!cheat_ok(c, am, v, Some(Cheat::CarryField), T::Honest));
}

/// the verifier's circuit, built from the statement alone, has the prover's rows and triples (no witness value moves
/// the shape); the row count per variant, `C0` and `C1`, printed for the record (Q4)
#[test]
fn verifier_shape_is_provers() {
    let p = Params::proven();
    for c1 in [false, true] {
        for step_a in [false, true] {
            for a in [false, true] {
                for l in [false, true] {
                    for m in [PoolMatrix::Mds, PoolMatrix::P2] {
                        let c = Case { step_a, a, l, m };
                        let am = Amounts::of(c);
                        let (stmt, wit) = fixture(c, am, am.v(), None, T::Honest);
                        let mut s = pqz_stmt::pool::decode_pool(OP, &stmt).expect("decodes");
                        if c1 {
                            // the same statement under CREATOR (Task 11): the C flag and the memo words
                            let name = if step_a {
                                PoolName::WithdrawCommit
                            } else {
                                PoolName::Withdraw
                            };
                            let f = Flags {
                                a,
                                c: true,
                                l,
                                u: false,
                            };
                            s.header.op_tag = op_tag(name, f);
                            let Body::Withdraw(x) = &mut s.body else {
                                unreachable!()
                            };
                            x.v_memo_salt = Some(([1, 2], [3, 4]));
                        }
                        let stmt = s.encode().expect("canonical");
                        let prover = rel::build(&s, Some(&wit), p.ell).expect("prover");
                        let verifier = rel::build(&s, None, p.ell).expect("verifier");
                        assert_eq!(prover.m(), verifier.m(), "{c:?}");
                        assert_eq!(prover.triples, verifier.triples, "{c:?}");
                        assert_eq!(rel::rows_of(OP, &stmt, &p), Some(verifier.m()));
                        eprintln!("rows c1={c1} {c:?}: {}", verifier.m());
                    }
                }
            }
        }
    }
}

/// Task 15 (Q3's forced hook, review R3-4): a `WITHDRAW A1` circuit's proof over a `WITHDRAW-COMMIT A0` statement of
/// the same length (the `A1` statement's own bytes under the other opTag, a canonical step-A statement) is refused by
/// the real verifier; the same forced prover over its own statement is accepted
#[test]
fn forced_withdraw_a1_as_commit_a0() {
    let a1 = Case {
        step_a: false,
        a: true,
        l: false,
        m: PoolMatrix::Mds,
    };
    let am = Amounts::of(a1);
    let (s_a1, w) = fixture(a1, am, am.v(), None, T::Honest);
    let mut s_c0 = s_a1.clone();
    let a0 = Flags {
        a: false,
        c: false,
        l: false,
        u: false,
    };
    s_c0[..32].copy_from_slice(&op_tag(PoolName::WithdrawCommit, a0));
    assert!(decode_pool(OP, &s_c0).is_ok());
    let p = Params::proven();
    let own = rel::prove_forced(OP, &s_a1, &s_a1, &w, [3; 32], &p).expect("proves");
    assert!(rel::verify(OP, &s_a1, &own, &p));
    let pf = rel::prove_forced(OP, &s_c0, &s_a1, &w, [3; 32], &p).expect("proves");
    assert!(!rel::verify(OP, &s_c0, &pf, &p));
}

/// Q3: the deterministic provers regenerate byte-identical proofs from the same seed, another seed another proof
#[test]
fn seeded_is_deterministic() {
    let am = Amounts::of(PUB);
    let (stmt, wit) = fixture(PUB, am, am.v(), None, T::Honest);
    let p = Params::proven();
    let a = rel::prove(OP, &stmt, &wit, [3; 32], &p).unwrap();
    assert_eq!(a, rel::prove(OP, &stmt, &wit, [3; 32], &p).unwrap());
    assert_eq!(
        a,
        rel::prove_cheat(OP, &stmt, &wit, [3; 32], &p, None).unwrap()
    );
    assert!(a != rel::prove(OP, &stmt, &wit, [4; 32], &p).unwrap());
}

/// the verifier's first check: a proof one byte above `max_proof_len` is refused (an honest proof padded)
#[test]
fn verify_refuses_max_plus_one() {
    let am = Amounts::of(PUB);
    let (stmt, wit) = fixture(PUB, am, am.v(), None, T::Honest);
    let p = Params::proven();
    let mut pf = rel::prove(OP, &stmt, &wit, [3; 32], &p).unwrap();
    assert!(rel::verify(OP, &stmt, &pf, &p));
    let max = h::max_proof_len_of(OP, &stmt).unwrap();
    pf.resize(max + 1, 0);
    assert!(!rel::verify(OP, &stmt, &pf, &p));
}
