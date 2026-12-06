// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Op 8, `R_NOTE_IN` (pqz-pool L0 Task 12, core §7.2): positives under `LINEAGE` (`β` the constant 0) and `CREATOR`
//! (`β ∈ {0, 1}`), both matrices, `r`, `e1`, `e2` at their bounds; the two variants' equal length; per constraint a
//! cheat the real verifier refuses, every other constraint met at its values (the statement and the witness computed
//! here from `pool::hash` and `ring`'s reference). Each cheat's mutant (runs/2026-12-02-pqz-pool-l0-l1-mutants.py,
//! `POOL_TASK=12`) is killed by it. The U-1 check's PQZH half: PQZH op 1 and `R_NOTE_IN` prove the same bounds
//! `BETA_S`, `BETA_E`, `BETA_2` of `set.rs`. UNAUDITED.
#![cfg(feature = "test-hooks")]

use pqz_stmt::pool::{
    op_tag, Body, Flags, Header, NoteIn, PoolName, PoolStmt, PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2,
};
use pqzh_ligero::fq::Fq;
use pqzh_ligero::pool::cs::range_of;
use pqzh_ligero::pool::hooks::Cheat;
use pqzh_ligero::pool::rel::{self, NoteInWit, Wit};
use pqzh_ligero::pool::{self as h, PoolMatrix, D8};
use pqzh_ligero::ring::{digits, encrypt, keypair, polys, Poly, N};
use pqzh_ligero::set::{BETA_2, BETA_E, BETA_S};
use pqzh_ligero::Params;

const OP: u8 = 8;
const M32: u64 = 0xffff_ffff;
/// the deposit's value: digit 1 is not zero (cheat_ni_digit_16 borrows from it)
const VALUE: u64 = 0x0000_1234_5678_9abc;

fn w8(s: &str) -> D8 {
    h::expand(s.as_bytes(), 8).try_into().unwrap()
}

fn words(x: &D8) -> [u64; 8] {
    x.map(|f| f.0)
}

fn canon(p: &[Poly]) -> Vec<u64> {
    p.iter().flatten().map(|&c| Fq::from_i64(c).0).collect()
}

/// `n` values, every `step`-th `±x` alternately, the rest 0
fn small(n: usize, step: usize, x: i64) -> Vec<i64> {
    (0..n)
        .map(|i| match (i % step, i % (2 * step)) {
            (0, 0) => x,
            (0, _) => -x,
            _ => 0,
        })
        .collect()
}

/// `Σ d_i 16^i`
fn value(d: &[u64; 16]) -> u64 {
    d.iter().enumerate().map(|(i, x)| x << (4 * i)).sum()
}

fn digits_of(v: u64) -> [u64; 16] {
    digits(v).map(u64::from)
}

/// a note-in: the witness, and the statement changes a cheat makes (the intact circuit refuses each)
#[derive(Clone)]
struct Fx {
    c1: bool,
    m: PoolMatrix,
    beta: u64,
    digits: [u64; 16],
    r: Vec<i64>,
    e1: Vec<i64>,
    e2: Vec<i64>,
    /// `v_t` encrypts these digits instead of the witness's
    enc_digits: Option<[u64; 16]>,
    /// `c` over another `β`
    c_beta: Option<u64>,
    /// `c` over another `p`
    c_p: bool,
    /// `cm` over another value
    cm_v: Option<u64>,
}

impl Fx {
    fn new(c1: bool) -> Fx {
        let mut e2 = vec![0i64; 16];
        e2[3] = 5;
        e2[9] = -7;
        Fx {
            c1,
            m: PoolMatrix::Mds,
            beta: 0,
            digits: digits_of(VALUE),
            r: small(N, 4, 1),
            e1: small(N, 3, 2),
            e2,
            enc_digits: None,
            c_beta: None,
            c_p: false,
            cm_v: None,
        }
    }

    /// the statement and the witness
    fn make(&self) -> (Vec<u8>, Wit) {
        let m = self.m;
        let pi = h::pool_dom(&[7; 32], &[0x11; 20]);
        let pk = keypair(&polys(&small(N, 5, 1)), &polys(&small(N, 7, 1)));
        let enc = self.enc_digits.unwrap_or(self.digits);
        let msg: [u8; 16] = std::array::from_fn(|i| enc[i] as u8);
        let (u, vs) = encrypt(
            &[&pk],
            &[msg],
            &polys(&self.r),
            &polys(&self.e1),
            std::slice::from_ref(&self.e2),
        );
        let p = w8("p");
        let label = h::sponge(m, h::TAG_LABEL, &pi, &[Fq(17)]);
        let mut pc = p;
        if self.c_p {
            pc[0] += Fq::ONE;
        }
        let mut bw = [Fq::ZERO; 8];
        bw[0] = Fq(self.c_beta.unwrap_or(self.beta));
        let c = h::tcompress(m, h::TAG_COMMIT, &pi, &pc, &bw);
        let v = self.cm_v.unwrap_or(value(&self.digits));
        let msg: Vec<Fq> = [Fq(v & M32), Fq(v >> 32), Fq(self.beta)]
            .into_iter()
            .chain(label)
            .chain(p)
            .collect();
        let cm = h::sponge(m, h::TAG_LEAF, &pi, &msg);
        let body = NoteIn {
            pi: pi.map(|f| f.0),
            label: words(&label),
            c: words(&c),
            cm: words(&cm),
            pk_pool: canon(&pk),
            u: canon(&u),
            v_t: std::array::from_fn(|i| Fq::from_i64(vs[0][i]).0),
        };
        let f = Flags {
            a: false,
            c: self.c1,
            l: false,
            u: false,
        };
        let stmt = PoolStmt {
            header: Header {
                op_tag: op_tag(PoolName::NoteIn, f),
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
            body: Body::NoteIn(body),
        }
        .encode()
        .expect("a canonical statement");
        let wit = NoteInWit {
            r: self.r.clone(),
            e1: self.e1.clone(),
            e2: self.e2.clone(),
            digits: self.digits,
            beta: self.beta,
            p,
        };
        (stmt, Wit::NoteIn(wit))
    }
}

/// the honest prover's proof, verified
fn honest(f: &Fx) -> bool {
    let (stmt, wit) = f.make();
    let p = Params::proven();
    let pf = rel::prove(OP, &stmt, &wit, [3; 32], &p).expect("the honest prover");
    assert!((1..=h::max_proof_len_of(OP, &stmt).unwrap()).contains(&pf.len()));
    rel::verify(OP, &stmt, &pf, &p)
}

/// a cheat's proof (no prover check) refused by the real verifier
fn refused(f: &Fx, cheat: Option<Cheat>) -> bool {
    let (stmt, wit) = f.make();
    let p = Params::proven();
    let pf = rel::prove_cheat(OP, &stmt, &wit, [3; 32], &p, cheat).expect("proves");
    !rel::verify(OP, &stmt, &pf, &p)
}

#[test]
fn positive_c0() {
    assert!(honest(&Fx::new(false)));
}

#[test]
fn positive_c1() {
    assert!(honest(&Fx::new(true)));
    let mut f = Fx::new(true);
    f.beta = 1;
    assert!(honest(&f));
}

#[test]
fn positive_p2() {
    for c1 in [false, true] {
        let mut f = Fx::new(c1);
        f.m = PoolMatrix::P2;
        assert!(honest(&f));
    }
}

/// `r`, `e1`, `e2` each with its l2 norm exactly at its bound: accepted (the controls of the norm cheats)
#[test]
fn bounds_at_the_limit() {
    let mut f = Fx::new(true);
    f.r = vec![0; N];
    f.r[0] = BETA_S as i64;
    f.e1 = vec![0; N];
    f.e1[0] = BETA_E as i64;
    f.e2 = vec![0; 16];
    f.e2[0] = BETA_2 as i64;
    assert!(honest(&f));
}

/// both statements `560 + 16 N` bytes (37,424 at `n2304-kmax4096`), the opTags differ, each proof verifies only under
/// its own tag
#[test]
fn same_length_c0_c1() {
    let p = Params::proven();
    let (s0, w0) = Fx::new(false).make();
    let (s1, w1) = Fx::new(true).make();
    assert_eq!(s0.len(), 192 + 6 * 8 + 3 * 64 + 2 * N * 8 + 16 * 8);
    assert_eq!(s0.len(), s1.len());
    if N == 2304 {
        assert_eq!(s0.len(), 37_424);
    }
    assert_ne!(s0[..32], s1[..32], "the opTags differ");
    assert_eq!(s0[32..], s1[32..], "the same body");
    let p0 = rel::prove(OP, &s0, &w0, [3; 32], &p).expect("C0");
    let p1 = rel::prove(OP, &s1, &w1, [3; 32], &p).expect("C1");
    assert!(rel::verify(OP, &s0, &p0, &p) && rel::verify(OP, &s1, &p1, &p));
    assert!(!rel::verify(OP, &s1, &p0, &p) && !rel::verify(OP, &s0, &p1, &p));
}

/// the verifier's circuit has the prover's rows and triples; the row count per variant printed for the record (Q4)
#[test]
fn verifier_shape_is_provers() {
    let p = Params::proven();
    for c1 in [false, true] {
        for m in [PoolMatrix::Mds, PoolMatrix::P2] {
            let mut f = Fx::new(c1);
            f.m = m;
            let (stmt, wit) = f.make();
            let s = pqz_stmt::pool::decode_pool(OP, &stmt).expect("decodes");
            let prover = rel::build(&s, Some(&wit), p.ell).expect("prover");
            let verifier = rel::build(&s, None, p.ell).expect("verifier");
            assert_eq!(prover.m(), verifier.m());
            assert_eq!(prover.triples, verifier.triples);
            assert_eq!(rel::rows_of(OP, &stmt, &p), Some(verifier.m()));
            eprintln!("rows c1={c1} {m:?}: {}", verifier.m());
        }
    }
}

/// U-1, the PQZH half: PQZH op 1's big groups and `R_NOTE_IN`'s `(r, e1)` carry `BETA_S`, `BETA_E` of `set.rs` at the
/// same per-value ranges, op 1's `e2` values `BETA_2`'s range; on `R_NOTE_IN`'s leg `e2` at `BETA_2` is accepted
/// (`bounds_at_the_limit`) and one unit over refused
#[test]
fn pqzh_op1_bounds_equal_note_in() {
    let p = Params::proven();
    let g = |b: usize| (range_of(b).0, range_of(b).1, (b * b) as i64);
    let (s, e) = (g(BETA_S), g(BETA_E));
    let op1 = pqzh_ligero::cs::Layout::new(pqz_stmt::Form::Transfer, p.ell);
    let groups: Vec<_> = op1.big.iter().map(|x| (x.bits, x.off, x.b2)).collect();
    assert_eq!(groups, vec![s, e, s, e]);
    assert_eq!((op1.small[0].bits, op1.small[0].off), range_of(BETA_2));
    let (stmt, wit) = Fx::new(true).make();
    let st = pqz_stmt::pool::decode_pool(OP, &stmt).expect("decodes");
    let b = rel::build(&st, Some(&wit), p.ell).expect("prover");
    let ni: Vec<_> = b.bigs.iter().map(|x| (x.bits, x.off, x.b2)).collect();
    assert_eq!(ni, vec![s, e]);
    let mut f = Fx::new(true);
    f.e2 = vec![0; 16];
    f.e2[0] = BETA_2 as i64;
    f.e2[1] = 1;
    assert!(refused(&f, None));
}

/// `c` binds `β`: `c = C_11(p, (1, 0^7))` against the leaf's `β = 0`
#[test]
fn cheat_c_beta() {
    let mut f = Fx::new(true);
    f.c_beta = Some(1);
    assert!(refused(&f, None));
}

#[test]
fn cheat_c_p() {
    let mut f = Fx::new(false);
    f.c_p = true;
    assert!(refused(&f, None));
}

/// `C1`: `β = 2` in `c` and `cm` alike, only `β`'s boolean check broken
#[test]
fn cheat_beta_two() {
    let mut f = Fx::new(true);
    f.beta = 2;
    assert!(refused(&f, None));
}

/// the leaf's value one more than the digits' (the mutant's free limbs read the hook)
#[test]
fn cheat_cm_value() {
    let mut f = Fx::new(false);
    f.cm_v = Some(VALUE + 1);
    assert!(refused(&f, Some(Cheat::CmValue)));
}

/// `C0`: `β = 1` in `c` and `cm`
#[test]
fn cheat_beta_c0() {
    let mut f = Fx::new(false);
    f.beta = 1;
    assert!(refused(&f, None));
}

/// `r`'s squared norm `BETA_S^2 + 1`, the extra unit in the last coefficient (L3's sparse remainder where `N mod l
/// != 0`), every value in its range
#[test]
fn cheat_r_norm() {
    let mut f = Fx::new(false);
    f.r = vec![0; N];
    f.r[0] = BETA_S as i64;
    f.r[N - 1] = 1;
    assert!(refused(&f, None));
}

#[test]
fn cheat_e1_norm() {
    let mut f = Fx::new(false);
    f.e1 = vec![0; N];
    f.e1[0] = BETA_E as i64;
    f.e1[N - 1] = 1;
    assert!(refused(&f, None));
}

/// digit 0 holding 16 (digit 1 one less: the same value, the same limbs), encrypted as such
#[test]
fn cheat_ni_digit_16() {
    for c1 in [false, true] {
        let mut f = Fx::new(c1);
        f.digits[0] += 16;
        f.digits[1] -= 1;
        assert_eq!(value(&f.digits), VALUE);
        assert!(refused(&f, None));
    }
}

/// the sink credit's `v_t` encrypts other digits than the witness's (norms kept): only that row broken (the spike's
/// `DropVRow`, Fable FP-1)
#[test]
fn cheat_ni_enc() {
    for c1 in [false, true] {
        let mut f = Fx::new(c1);
        f.enc_digits = Some(digits_of(VALUE + 1));
        assert!(refused(&f, None));
    }
}
