// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Op 12, the ragequit (`RAGEQUIT-PUB`, `RAGEQUIT-HID`, core §7.6), and op 14, the link (`LINK`, §7.8) (pqz-pool L0
//! Task 14): positives `PUB` and `HID` at `C0/C1` (`HID` at `U0/U1`), the link; per constraint a cheat the real
//! verifier refuses, every other constraint met at its values (the opened leaf, the nullifier, the key chain under
//! `C0` on `PUB` and `HID`, the public payout, the hidden payout's legs and shared `r`; the link's high digits, its
//! commitment and its ciphertext). Each cheat's mutant (`POOL_TASK=14`) is killed by it. UNAUDITED.
#![cfg(feature = "test-hooks")]

use pqz_stmt::pool::{
    op_tag, Body, Flags, Header, Link, Payout, PoolName, PoolStmt, Ragequit, PQZH_POOL_ID_MDS,
    PQZH_POOL_ID_P2,
};
use pqzh_ligero::fq::Fq;
use pqzh_ligero::pool::hooks::Cheat;
use pqzh_ligero::pool::rel::{self, Keys, LinkWit, OutWit, Owner, RagequitWit, Wit};
use pqzh_ligero::pool::{self as h, PoolMatrix, D8};
use pqzh_ligero::ring::{digits, encrypt, keypair, polys, Poly, N};
use pqzh_ligero::Params;

const OP_RQ: u8 = 12;
const OP_LN: u8 = 14;
const M32: u64 = 0xffff_ffff;
const IDX: u32 = 0x0123_4567;
const V_NOTE: u64 = 0x0012_3456_789a;
const N_DEP: u32 = 0x0abc_def1;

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

fn pi() -> h::Dom {
    h::pool_dom(&[7; 32], &[0x11; 20])
}

fn msg(d: [u64; 16]) -> [u8; 16] {
    std::array::from_fn(|i| d[i] as u8)
}

fn header(name: PoolName, c: bool, u: bool, m: PoolMatrix) -> Header {
    Header {
        op_tag: op_tag(
            name,
            Flags {
                a: false,
                c,
                l: false,
                u,
            },
        ),
        psid: if m == PoolMatrix::Mds {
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

/// a ragequit and the cheat's changes
#[derive(Clone)]
struct Rq {
    c1: bool,
    hid: bool,
    u1: bool,
    m: PoolMatrix,
    beta: u64,
    /// the statement's `cm` over another `ρ`
    cm_other: bool,
    /// the statement's `nf` at `idx + 1`
    nf_other: bool,
    /// `PUB`: the statement's amount
    amount: u64,
    /// `HID`: `v_D` / `v_a` encrypt these digits
    enc_d: Option<[u64; 16]>,
    enc_a: Option<[u64; 16]>,
    /// `v_a` under `r_0 + 1`
    r_a_bump: bool,
    cheat: Option<Cheat>,
}

impl Rq {
    fn new(c1: bool, hid: bool, u1: bool) -> Rq {
        Rq {
            c1,
            hid,
            u1,
            m: PoolMatrix::Mds,
            beta: 0,
            cm_other: false,
            nf_other: false,
            amount: V_NOTE,
            enc_d: None,
            enc_a: None,
            r_a_bump: false,
            cheat: None,
        }
    }

    fn make(&self) -> (Vec<u8>, Wit) {
        let (m, pi) = (self.m, pi());
        let on = |x: Cheat| self.cheat == Some(x);
        let z6 = [Fq::ZERO; 6];
        let keys = Keys {
            ask: w8("ask"),
            nk: w8("nk"),
            d_k: w8("d_k"),
        };
        let rho = w8("rho");
        let label = h::sponge(m, h::TAG_LABEL, &pi, &[Fq(u64::from(N_DEP))]);
        let a = if self.c1 {
            w8("an address")
        } else {
            let mut o = keys.o(m);
            if on(Cheat::Ivk) {
                o = bump(&o);
            }
            let mut a = h::tcompress(m, h::TAG_ADDR, &z6, &o, &keys.d_k);
            if on(Cheat::Addr) {
                a = bump(&a);
            }
            a
        };
        let rc = if self.cm_other { bump(&rho) } else { rho };
        let p = h::tcompress(m, h::TAG_PRE, &pi, &a, &rc);
        let lm: Vec<Fq> = [Fq(V_NOTE & M32), Fq(V_NOTE >> 32), Fq(self.beta)]
            .into_iter()
            .chain(label)
            .chain(p)
            .collect();
        let cm = h::sponge(m, h::TAG_LEAF, &pi, &lm);
        let ni = IDX + u32::from(self.nf_other);
        let nf = if self.c1 {
            h::sponge(m, h::TAG_NF, &h::nf_dom(&pi, ni), &rho)
        } else {
            let nk = if on(Cheat::NfNk) {
                bump(&keys.nk)
            } else {
                keys.nk
            };
            h::nf_lineage(m, &pi, ni, &nk, &rho)
        };
        let (payout, out) = if self.hid {
            let pk_d = keypair(&polys(&small(N, 5, 1)), &polys(&small(N, 7, 1)));
            let pk_a = keypair(&polys(&small(N, 6, 1)), &polys(&small(N, 9, 1)));
            let (r, e1) = (small(N, 4, 1), small(N, 3, 2));
            let (mut e2_d, mut e2_a) = (vec![0i64; 16], vec![0i64; 16]);
            e2_d[1] = 4;
            e2_a[7] = -6;
            let d = digits_of(V_NOTE);
            let (u, vd) = encrypt(
                &[&pk_d],
                &[msg(self.enc_d.unwrap_or(d))],
                &polys(&r),
                &polys(&e1),
                std::slice::from_ref(&e2_d),
            );
            let mut ra = r.clone();
            if self.r_a_bump {
                ra[0] += 1;
            }
            let (_, va) = encrypt(
                &[&pk_a],
                &[msg(self.enc_a.unwrap_or(d))],
                &polys(&ra),
                &polys(&e1),
                std::slice::from_ref(&e2_a),
            );
            (
                Payout::Hidden {
                    pk_d: canon(&pk_d),
                    pk_a: self.u1.then(|| canon(&pk_a)),
                    u: canon(&u),
                    v_d: v16(&vd[0]),
                    v_a: self.u1.then(|| v16(&va[0])),
                },
                Some(OutWit {
                    digits: d,
                    r,
                    e1,
                    e2_r: e2_d,
                    e2_a: self.u1.then_some(e2_a),
                }),
            )
        } else {
            (Payout::Public(self.amount), None)
        };
        let body = Ragequit {
            depositor: [0x5a; 32],
            pi: pi.map(|f| f.0),
            idx: IDX,
            cm: words(&cm),
            label: words(&label),
            nf: words(&nf),
            payout,
        };
        let name = if self.hid {
            PoolName::RagequitHid
        } else {
            PoolName::RagequitPub
        };
        let stmt = PoolStmt {
            header: header(name, self.c1, self.u1, m),
            body: Body::Ragequit(body),
        }
        .encode()
        .expect("a canonical statement");
        let wit = RagequitWit {
            v: V_NOTE,
            beta: self.beta,
            rho,
            owner: if self.c1 {
                Owner::Addr(a)
            } else {
                Owner::Keys(keys)
            },
            out,
        };
        (stmt, Wit::Ragequit(wit))
    }
}

/// a link and the cheat's changes
#[derive(Clone)]
struct Ln {
    m: PoolMatrix,
    /// the witness's digits (also the ciphertext's unless `enc`)
    digits: [u64; 16],
    enc: Option<[u64; 16]>,
    commit_other: bool,
}

impl Ln {
    fn new() -> Ln {
        Ln {
            m: PoolMatrix::Mds,
            digits: digits_of(u64::from(N_DEP)),
            enc: None,
            commit_other: false,
        }
    }

    fn make(&self) -> (Vec<u8>, Wit) {
        let (m, pi) = (self.m, pi());
        let pk_a = keypair(&polys(&small(N, 6, 1)), &polys(&small(N, 9, 1)));
        let (r, e1) = (small(N, 4, 1), small(N, 3, 2));
        let mut e2 = vec![0i64; 16];
        e2[11] = 3;
        let (u, vl) = encrypt(
            &[&pk_a],
            &[msg(self.enc.unwrap_or(self.digits))],
            &polys(&r),
            &polys(&e1),
            std::slice::from_ref(&e2),
        );
        let rho_l = w8("rho_l");
        let n: u64 = self.digits[..8]
            .iter()
            .enumerate()
            .map(|(i, x)| x << (4 * i))
            .sum();
        let mut nw = [Fq::ZERO; 8];
        nw[0] = Fq(n);
        let rc = if self.commit_other {
            bump(&rho_l)
        } else {
            rho_l
        };
        let lc = h::tcompress(m, h::TAG_LINK, &pi, &rc, &nw);
        let body = Link {
            pi: pi.map(|f| f.0),
            link_commit: words(&lc),
            pk_a: canon(&pk_a),
            u_l: canon(&u),
            v_l: v16(&vl[0]),
        };
        let stmt = PoolStmt {
            header: header(PoolName::Link, false, false, m),
            body: Body::Link(body),
        }
        .encode()
        .expect("a canonical statement");
        let wit = LinkWit {
            digits: self.digits,
            rho_l,
            r,
            e1,
            e2,
        };
        (stmt, Wit::Link(wit))
    }
}

fn prove_ok(op: u8, (stmt, wit): (Vec<u8>, Wit)) -> bool {
    let p = Params::proven();
    let pf = rel::prove(op, &stmt, &wit, [3; 32], &p).expect("the honest prover");
    assert!((1..=h::max_proof_len_of(op, &stmt).unwrap()).contains(&pf.len()));
    rel::verify(op, &stmt, &pf, &p)
}

/// a cheat's proof (no prover check, the hook in force) refused by the real verifier
fn refused(op: u8, (stmt, wit): (Vec<u8>, Wit), cheat: Option<Cheat>) -> bool {
    let p = Params::proven();
    let pf = rel::prove_cheat(op, &stmt, &wit, [3; 32], &p, cheat).expect("proves");
    !rel::verify(op, &stmt, &pf, &p)
}

fn rq_refused(f: &Rq) -> bool {
    refused(OP_RQ, f.make(), f.cheat)
}

#[test]
fn ragequit_positives() {
    for c1 in [false, true] {
        assert!(
            prove_ok(OP_RQ, Rq::new(c1, false, false).make()),
            "PUB C{}",
            c1 as u8
        );
        for u1 in [false, true] {
            assert!(
                prove_ok(OP_RQ, Rq::new(c1, true, u1).make()),
                "HID C{} U{}",
                c1 as u8,
                u1 as u8
            );
        }
    }
    let mut f = Rq::new(true, false, false);
    f.beta = 1;
    assert!(prove_ok(OP_RQ, f.make()), "C1 beta 1");
    for hid in [false, true] {
        let mut f = Rq::new(false, hid, hid);
        f.m = PoolMatrix::P2;
        assert!(prove_ok(OP_RQ, f.make()), "p2");
    }
}

#[test]
fn link_positive() {
    assert!(prove_ok(OP_LN, Ln::new().make()));
    let mut f = Ln::new();
    f.m = PoolMatrix::P2;
    assert!(prove_ok(OP_LN, f.make()));
}

/// `C0` and `C1` statements of the same lengths (`PUB` 480 B, `HID` `600 + 16N` / `728 + 24N` B), the opTags apart
#[test]
fn ragequit_c0_c1_same_length() {
    for (hid, u1, len) in [
        (false, false, 480),
        (true, false, 600 + 16 * N),
        (true, true, 728 + 24 * N),
    ] {
        let (s0, _) = Rq::new(false, hid, u1).make();
        let (s1, _) = Rq::new(true, hid, u1).make();
        assert_eq!((s0.len(), s1.len()), (len, len));
        assert_ne!(s0[..32], s1[..32]);
    }
}

/// the verifier's circuit has the prover's rows and triples; the row count per variant printed for the record (Q4)
#[test]
fn verifier_shape_is_provers() {
    let p = Params::proven();
    let mut cases: Vec<(u8, String, (Vec<u8>, Wit))> = vec![];
    for m in [PoolMatrix::Mds, PoolMatrix::P2] {
        for c1 in [false, true] {
            for (hid, u1) in [(false, false), (true, false), (true, true)] {
                let mut f = Rq::new(c1, hid, u1);
                f.m = m;
                let k = format!("RAGEQUIT hid={hid} c1={c1} u1={u1} {m:?}");
                cases.push((OP_RQ, k, f.make()));
            }
        }
        let mut f = Ln::new();
        f.m = m;
        cases.push((OP_LN, format!("LINK {m:?}"), f.make()));
    }
    for (op, k, (stmt, wit)) in cases {
        let s = pqz_stmt::pool::decode_pool(op, &stmt).expect("decodes");
        let prover = rel::build(&s, Some(&wit), p.ell).expect("prover");
        let verifier = rel::build(&s, None, p.ell).expect("verifier");
        assert_eq!(prover.m(), verifier.m(), "{k}");
        assert_eq!(prover.triples, verifier.triples, "{k}");
        assert_eq!(rel::rows_of(op, &stmt, &p), Some(verifier.m()));
        eprintln!("rows {k}: {}", verifier.m());
    }
}

/// the opened leaf is not the statement's `cm` (another `ρ` in it), `PUB` and `HID`
#[test]
fn cheat_rq_leaf() {
    for (c1, hid) in [(false, false), (true, true)] {
        let mut f = Rq::new(c1, hid, false);
        f.cm_other = true;
        assert!(rq_refused(&f));
    }
}

/// the statement's nullifier at another index
#[test]
fn cheat_rq_nf() {
    for c1 in [false, true] {
        let mut f = Rq::new(c1, false, false);
        f.nf_other = true;
        assert!(rq_refused(&f));
    }
}

/// the key chain at `C0`, on `PUB` and `HID` each
fn key_cheat(c: Cheat) {
    for hid in [false, true] {
        let mut f = Rq::new(false, hid, false);
        f.cheat = Some(c);
        assert!(rq_refused(&f), "{c:?} hid={hid}");
    }
}

#[test]
fn cheat_rq_ak() {
    key_cheat(Cheat::Ak);
}

#[test]
fn cheat_rq_ivk() {
    key_cheat(Cheat::Ivk);
}

#[test]
fn cheat_rq_addr() {
    key_cheat(Cheat::Addr);
}

#[test]
fn cheat_rq_nf_nk() {
    key_cheat(Cheat::NfNk);
}

/// `PUB`: the statement's amount one more than the opened value, at `C0` and `C1`
#[test]
fn cheat_rq_payout_value() {
    for c1 in [false, true] {
        let mut f = Rq::new(c1, false, false);
        f.amount = V_NOTE + 1;
        assert!(rq_refused(&f));
    }
}

/// `HID U1`: the auditor copy of other digits
#[test]
fn cheat_rq_va_digits() {
    let mut f = Rq::new(false, true, true);
    f.enc_a = Some(digits_of(V_NOTE + 1));
    assert!(rq_refused(&f));
}

/// `HID U1`: the auditor leg under another `r`
#[test]
fn cheat_rq_shared_r() {
    let mut f = Rq::new(false, true, true);
    f.r_a_bump = true;
    f.cheat = Some(Cheat::SharedR);
    assert!(rq_refused(&f));
}

/// `HID`: the payout's `v_D` encrypts other digits than the witness's (norms kept), at `C0/C1 × U0/U1`
#[test]
fn cheat_rq_enc() {
    for c1 in [false, true] {
        for u1 in [false, true] {
            let mut f = Rq::new(c1, true, u1);
            f.enc_d = Some(digits_of(V_NOTE + 1));
            assert!(rq_refused(&f), "C{} U{}", c1 as u8, u1 as u8);
        }
    }
}

/// digit 8 is 1: the commitment over `n` (the low digits) valid, the ciphertext carrying the digit
#[test]
fn cheat_link_digit8() {
    let mut f = Ln::new();
    f.digits[8] = 1;
    assert!(refused(OP_LN, f.make(), None));
}

#[test]
fn cheat_link_commit() {
    let mut f = Ln::new();
    f.commit_other = true;
    assert!(refused(OP_LN, f.make(), None));
}

/// the ciphertext encrypts other digits than the committed ones (high digits zero, the commitment valid): only the
/// ciphertext ↔ committed-digits binding is broken (Codex AB-5)
#[test]
fn cheat_link_enc() {
    let mut f = Ln::new();
    f.enc = Some(digits_of(u64::from(N_DEP) + 1));
    assert!(refused(OP_LN, f.make(), None));
}
