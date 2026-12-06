// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Op 10, the merged hidden withdraw (`WITHDRAW-HIDDEN`, core §7.4: §7.3 with `w` hidden as the payout digits `δ`,
//! encrypted to the recipient and, under `U1`, the auditor with one short `(r, e1)`), and op 11, `R_NOTE_OUT` (§7.5,
//! step B) (pqz-pool L0 Task 13): positives at `C0/C1 × U0/U1` and `U0/U1`, both matrices; per constraint a cheat the
//! real verifier refuses, every other constraint met at its values (the shared randomness and the auditor copy at op 10
//! and op 11, the digits in the conservation, step B's `cw`, each recipient leg, the auditor leg's `e2` norm, L3's
//! remainder in its norm, op 10's key chain). Each cheat's mutant (`POOL_TASK=13`) is killed by it. UNAUDITED.
#![cfg(feature = "test-hooks")]

use pqz_stmt::pool::{
    op_tag, Body, Flags, Header, NoteOut, PoolName, PoolStmt, WithdrawHidden, PQZH_POOL_ID_MDS,
    PQZH_POOL_ID_P2,
};
use pqzh_ligero::fq::Fq;
use pqzh_ligero::pool::hooks::Cheat;
use pqzh_ligero::pool::rel::{self, ChangeWit, Keys, NoteOutWit, OutWit, Wit, WithdrawWit};
use pqzh_ligero::pool::{self as h, PoolMatrix, D8, DEPTH};
use pqzh_ligero::ring::{digits, encrypt, keypair, polys, Poly, N};
use pqzh_ligero::set::{BETA_2, BETA_S};
use pqzh_ligero::Params;

const OP_H: u8 = 10;
const OP_O: u8 = 11;
const M32: u64 = 0xffff_ffff;
const SALT: [u64; 2] = [0x01_2345_6789, 0x0f_edcb_a987];
const IDX: u32 = 0x0123_4567;
const V_NOTE: u64 = 1_000_000_007_123;
const W: u64 = 0x0012_3456_789a;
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

fn canon(p: &[Poly]) -> Vec<u64> {
    p.iter().flatten().map(|&c| Fq::from_i64(c).0).collect()
}

fn v16(p: &Poly) -> [u64; 16] {
    std::array::from_fn(|i| Fq::from_i64(p[i]).0)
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

fn digits_of(v: u64) -> [u64; 16] {
    digits(v).map(u64::from)
}

fn value(d: &[u64; 16]) -> u64 {
    d.iter().enumerate().map(|(i, x)| x << (4 * i)).sum()
}

fn pi() -> h::Dom {
    h::pool_dom(&[7; 32], &[0x11; 20])
}

/// the payout's encryption and the cheat's changes to it, the conservation's `w`, step B's `cw`
#[derive(Clone)]
struct Fx {
    c1: bool,
    u1: bool,
    m: PoolMatrix,
    /// the witness's payout digits `δ`
    digits: [u64; 16],
    /// the `w` the change is built with (`v′ = v - w - fee`)
    w_cons: u64,
    /// `v_R` encrypts these digits
    enc_r: Option<[u64; 16]>,
    /// `v_a` encrypts these digits
    enc_a: Option<[u64; 16]>,
    r: Vec<i64>,
    e1: Vec<i64>,
    e2_r: Vec<i64>,
    e2_a: Vec<i64>,
    /// `v_a` under `r` with `r_0 + 1` (the mutant's second `r` reads the hook)
    r_a_bump: bool,
    /// the value a key-chain hook places, the statement built from it
    cheat: Option<Cheat>,
    /// step B's `cw` over another `ρ_w`
    cw_other: bool,
}

impl Fx {
    fn new(c1: bool, u1: bool) -> Fx {
        let mut e2_r = vec![0i64; 16];
        e2_r[2] = 9;
        let mut e2_a = vec![0i64; 16];
        e2_a[5] = -11;
        Fx {
            c1,
            u1,
            m: PoolMatrix::Mds,
            digits: digits_of(W),
            w_cons: W,
            enc_r: None,
            enc_a: None,
            r: small(N, 4, 1),
            e1: small(N, 3, 2),
            e2_r,
            e2_a,
            r_a_bump: false,
            cheat: None,
            cw_other: false,
        }
    }

    /// `(pk_R, pk_a, u, v_R, v_a)` as statement words, and the witness's encryption
    #[allow(clippy::type_complexity)]
    fn enc(
        &self,
    ) -> (
        Vec<u64>,
        Option<Vec<u64>>,
        Vec<u64>,
        [u64; 16],
        Option<[u64; 16]>,
        OutWit,
    ) {
        let pk_r = keypair(&polys(&small(N, 5, 1)), &polys(&small(N, 7, 1)));
        let pk_a = keypair(&polys(&small(N, 6, 1)), &polys(&small(N, 9, 1)));
        let msg = |d: [u64; 16]| -> [u8; 16] { std::array::from_fn(|i| d[i] as u8) };
        let (u, vr) = encrypt(
            &[&pk_r],
            &[msg(self.enc_r.unwrap_or(self.digits))],
            &polys(&self.r),
            &polys(&self.e1),
            std::slice::from_ref(&self.e2_r),
        );
        let mut ra = self.r.clone();
        if self.r_a_bump {
            ra[0] += 1;
        }
        let (_, va) = encrypt(
            &[&pk_a],
            &[msg(self.enc_a.unwrap_or(self.digits))],
            &polys(&ra),
            &polys(&self.e1),
            std::slice::from_ref(&self.e2_a),
        );
        let out = OutWit {
            digits: self.digits,
            r: self.r.clone(),
            e1: self.e1.clone(),
            e2_r: self.e2_r.clone(),
            e2_a: self.u1.then(|| self.e2_a.clone()),
        };
        (
            canon(&pk_r),
            self.u1.then(|| canon(&pk_a)),
            canon(&u),
            v16(&vr[0]),
            self.u1.then(|| v16(&va[0])),
            out,
        )
    }

    fn header(&self, name: PoolName) -> Header {
        let f = Flags {
            a: false,
            c: self.c1,
            l: false,
            u: self.u1,
        };
        Header {
            op_tag: op_tag(name, f),
            psid: if self.m == PoolMatrix::Mds {
                PQZH_POOL_ID_MDS
            } else {
                PQZH_POOL_ID_P2
            },
            chain_id: [1; 32],
            token: [0x11; 20],
            chain_uid: [7; 32],
            ctx: [9; 32],
        }
    }

    /// op 10's statement and witness: a `β = 0` note at `IDX`, its change kept
    fn hidden(&self) -> (Vec<u8>, Wit) {
        let (m, pi) = (self.m, pi());
        let on = |x: Cheat| self.cheat == Some(x);
        let z6 = [Fq::ZERO; 6];
        let keys = Keys {
            ask: w8("ask"),
            nk: w8("nk"),
            d_k: w8("d_k"),
        };
        let (rho, rho2) = (w8("rho"), w8("rho2"));
        let label = h::sponge(m, h::TAG_LABEL, &pi, &[Fq(4242)]);
        let mut o = keys.o(m);
        if on(Cheat::Ivk) {
            o = bump(&o);
        }
        let mut a = h::tcompress(m, h::TAG_ADDR, &z6, &o, &keys.d_k);
        if on(Cheat::Addr) {
            a = bump(&a);
        }
        let leaf = |v: u64, p: &D8| {
            let msg: Vec<Fq> = [Fq(v & M32), Fq(v >> 32), Fq::ZERO]
                .into_iter()
                .chain(label)
                .chain(*p)
                .collect();
            h::sponge(m, h::TAG_LEAF, &pi, &msg)
        };
        let p = h::tcompress(m, h::TAG_PRE, &pi, &a, &rho);
        let path: [D8; DEPTH] = std::array::from_fn(|i| w8(&format!("path{i}")));
        let root = h::root_of(m, &leaf(V_NOTE, &p), IDX, &path);
        let nf = if self.c1 {
            h::sponge(m, h::TAG_NF, &h::nf_dom(&pi, IDX), &rho)
        } else {
            let nk = if on(Cheat::NfNk) {
                bump(&keys.nk)
            } else {
                keys.nk
            };
            h::nf_lineage(m, &pi, IDX, &nk, &rho)
        };
        let change_v = V_NOTE - self.w_cons - FEE;
        let p2 = h::tcompress(m, h::TAG_PRE, &pi, &a, &rho2);
        let change_leaf = leaf(change_v, &p2);
        let v_memo_salt = self.c1.then(|| {
            let pad = h::tcompress(m, h::TAG_PAD, &h::pad_dom(&pi, SALT.map(Fq)), &rho2, &nf);
            let memo = [
                (Fq(change_v & M32) + pad[0]).0,
                (Fq(change_v >> 32) + pad[1]).0,
            ];
            (memo, SALT)
        });
        let (pk_r, pk_a, u, v_r, v_a, out) = self.enc();
        let body = WithdrawHidden {
            pi: pi.map(|f| f.0),
            root: words(&root),
            nf: words(&nf),
            change_leaf: words(&change_leaf),
            v_memo_salt,
            fee: FEE,
            pk_r,
            pk_a,
            u,
            v_r,
            v_a,
        };
        let stmt = PoolStmt {
            header: self.header(PoolName::WithdrawHidden),
            body: Body::WithdrawHidden(body),
        }
        .encode()
        .expect("a canonical statement");
        let wit = WithdrawWit {
            keys,
            rho,
            v: V_NOTE,
            beta: 0,
            label,
            idx: IDX,
            path,
            asp: None,
            change_v,
            change: ChangeWit::Kept { rho2 },
            link: None,
            cw: None,
            out: Some(out),
        };
        (stmt, Wit::Withdraw(wit))
    }

    /// op 11's statement and witness
    fn note_out(&self) -> (Vec<u8>, Wit) {
        let (m, pi) = (self.m, pi());
        let rho_w = w8("rho_w");
        let w = value(&self.digits);
        let rc = if self.cw_other { bump(&rho_w) } else { rho_w };
        let msg: Vec<Fq> = [Fq(w & M32), Fq(w >> 32)].into_iter().chain(rc).collect();
        let cw = h::sponge(m, h::TAG_CW, &pi, &msg);
        let (pk_r, pk_a, u, v_r, v_a, out) = self.enc();
        let body = NoteOut {
            pi: pi.map(|f| f.0),
            cw: words(&cw),
            pk_r,
            pk_a,
            u,
            v_r,
            v_a,
        };
        let stmt = PoolStmt {
            header: self.header(PoolName::NoteOut),
            body: Body::NoteOut(body),
        }
        .encode()
        .expect("a canonical statement");
        (stmt, Wit::NoteOut(NoteOutWit { rho_w, out }))
    }
}

/// the honest prover's proof of op `op`, verified
fn honest(op: u8, f: &Fx) -> bool {
    let (stmt, wit) = if op == OP_H { f.hidden() } else { f.note_out() };
    let p = Params::proven();
    let pf = rel::prove(op, &stmt, &wit, [3; 32], &p).expect("the honest prover");
    assert!((1..=h::max_proof_len_of(op, &stmt).unwrap()).contains(&pf.len()));
    rel::verify(op, &stmt, &pf, &p)
}

/// a cheat's proof (no prover check, `f.cheat`'s hook in force) refused by the real verifier
fn refused(op: u8, f: &Fx) -> bool {
    let (stmt, wit) = if op == OP_H { f.hidden() } else { f.note_out() };
    let p = Params::proven();
    let pf = rel::prove_cheat(op, &stmt, &wit, [3; 32], &p, f.cheat).expect("proves");
    !rel::verify(op, &stmt, &pf, &p)
}

#[test]
fn hidden_positives() {
    for c1 in [false, true] {
        for u1 in [false, true] {
            assert!(
                honest(OP_H, &Fx::new(c1, u1)),
                "C{} U{}",
                c1 as u8,
                u1 as u8
            );
        }
    }
    let mut f = Fx::new(true, true);
    f.m = PoolMatrix::P2;
    assert!(honest(OP_H, &f));
}

#[test]
fn note_out_positives() {
    for u1 in [false, true] {
        assert!(honest(OP_O, &Fx::new(false, u1)));
        let mut f = Fx::new(false, u1);
        f.m = PoolMatrix::P2;
        assert!(honest(OP_O, &f));
    }
}

/// the controls of the norm cheats: the auditor leg's `e2` at `BETA_2`, `r`'s whole norm in L3's remainder
#[test]
fn bounds_at_the_limit() {
    let mut f = Fx::new(false, true);
    f.e2_a = vec![0; 16];
    f.e2_a[0] = BETA_2 as i64;
    assert!(honest(OP_H, &f));
    let mut f = Fx::new(false, false);
    f.r = vec![0; N];
    f.r[N - 1] = BETA_S as i64;
    assert!(honest(OP_H, &f));
}

/// the verifier's circuit has the prover's rows and triples; the row count per variant printed for the record (Q4)
#[test]
fn verifier_shape_is_provers() {
    let p = Params::proven();
    for (op, cs) in [(OP_H, &[false, true][..]), (OP_O, &[false][..])] {
        for &c1 in cs {
            for u1 in [false, true] {
                for m in [PoolMatrix::Mds, PoolMatrix::P2] {
                    let mut f = Fx::new(c1, u1);
                    f.m = m;
                    let (stmt, wit) = if op == OP_H { f.hidden() } else { f.note_out() };
                    let s = pqz_stmt::pool::decode_pool(op, &stmt).expect("decodes");
                    let prover = rel::build(&s, Some(&wit), p.ell).expect("prover");
                    let verifier = rel::build(&s, None, p.ell).expect("verifier");
                    assert_eq!(prover.m(), verifier.m());
                    assert_eq!(prover.triples, verifier.triples);
                    assert_eq!(rel::rows_of(op, &stmt, &p), Some(verifier.m()));
                    eprintln!("rows op {op} c1={c1} u1={u1} {m:?}: {}", verifier.m());
                }
            }
        }
    }
}

/// the auditor leg under another `r` than the recipient's (`r_0 + 1`), at op 10 and op 11 `U1`
#[test]
fn cheat_shared_r() {
    let mut f = Fx::new(false, true);
    f.r_a_bump = true;
    f.cheat = Some(Cheat::SharedR);
    assert!(refused(OP_H, &f), "op 10");
    assert!(refused(OP_O, &f), "op 11");
}

/// the auditor copy of other digits, at op 10 and op 11 `U1`
#[test]
fn cheat_va_digits() {
    let mut f = Fx::new(false, true);
    f.enc_a = Some(digits_of(W + 1));
    assert!(refused(OP_H, &f), "op 10");
    assert!(refused(OP_O, &f), "op 11");
}

/// the digits (both legs) carry `w + 1`, the change is built from `w`
#[test]
fn cheat_w_digits_conservation() {
    let mut f = Fx::new(false, false);
    f.digits = digits_of(W + 1);
    f.cheat = Some(Cheat::WConserve);
    assert!(refused(OP_H, &f));
}

#[test]
fn cheat_noteout_cw() {
    let mut f = Fx::new(false, false);
    f.cw_other = true;
    assert!(refused(OP_O, &f));
}

/// op 10's recipient leg encrypts other digits than the witness's (norms kept), at `C0/C1 × U0/U1`
#[test]
fn cheat_h_enc() {
    for c1 in [false, true] {
        for u1 in [false, true] {
            let mut f = Fx::new(c1, u1);
            f.enc_r = Some(digits_of(W + 1));
            assert!(refused(OP_H, &f), "C{} U{}", c1 as u8, u1 as u8);
        }
    }
}

#[test]
fn cheat_noteout_enc() {
    for u1 in [false, true] {
        let mut f = Fx::new(false, u1);
        f.enc_r = Some(digits_of(W + 1));
        assert!(refused(OP_O, &f), "U{}", u1 as u8);
    }
}

/// the auditor leg's `e2` one unit over `BETA_2`, every value in range
#[test]
fn cheat_e2a_norm() {
    let mut f = Fx::new(false, true);
    f.e2_a = vec![0; 16];
    f.e2_a[0] = BETA_2 as i64;
    f.e2_a[1] = 1;
    assert!(refused(OP_H, &f));
}

/// `r`'s squared norm `BETA_S^2 + 1`, `BETA_S^2` of it in L3's sparse remainder, the slack set from the full rows alone
#[test]
fn cheat_l3_remainder() {
    let mut f = Fx::new(false, false);
    f.r = vec![0; N];
    f.r[0] = 1;
    f.r[N - 1] = BETA_S as i64;
    f.cheat = Some(Cheat::L3Rest);
    assert!(refused(OP_H, &f));
}

fn key_cheat(c: Cheat, c1s: &[bool]) {
    for &c1 in c1s {
        let mut f = Fx::new(c1, false);
        f.cheat = Some(c);
        assert!(refused(OP_H, &f), "{c:?} C{}", c1 as u8);
    }
}

#[test]
fn cheat_h_ak() {
    key_cheat(Cheat::Ak, &[false, true]);
}

#[test]
fn cheat_h_ivk() {
    key_cheat(Cheat::Ivk, &[false, true]);
}

#[test]
fn cheat_h_addr() {
    key_cheat(Cheat::Addr, &[false, true]);
}

#[test]
fn cheat_h_nf_nk() {
    key_cheat(Cheat::NfNk, &[false]);
}
