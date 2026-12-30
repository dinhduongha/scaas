// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Test fixtures (feature `test-hooks`, never in a production build): one honest statement and witness per pool
//! variant (PQP-0041's 31) and matrix, from fixed test secrets and the reference hash (`pool::hash`) and ring
//! (`ring::encrypt`); the same values as the relation tests' honest cases (tests/pool_*.rs). pqz-ffi's pool tests and
//! the vector generator prove them. UNAUDITED.

/// the relation tests' builders, cheats included (Task 20b: moved from tests/pool_*.rs; the vector generator's
/// `cheat.json` rows are built by them)
// the relation tests' builders with their cheats (hooks): `test-hooks` only; `honest` (below) is built under
// `ctgrind` too (L0+L1 review cx R-11)
#[cfg(feature = "test-hooks")]
pub mod cheats;
#[cfg(feature = "test-hooks")]
pub mod creator;
#[cfg(feature = "test-hooks")]
pub mod hidden;
pub mod note_in;
#[cfg(feature = "test-hooks")]
pub mod ragequit_link;
pub mod tax;
#[cfg(feature = "test-hooks")]
pub mod withdraw;

use pqz_stmt::pool::{
    op_tag, Amount, Body, Flags, Header, Link, NoteIn, NoteOut, Payout, PoolName, PoolStmt,
    Ragequit, SecondCopy, Withdraw, WithdrawHidden,
};

use super::hash::{self as h, PoolMatrix, D8, DEPTH};
use super::rel::{
    pool_id, ChangeWit, Keys, LinkWit, NoteInWit, NoteOutWit, OutWit, Owner, RagequitWit, Wit,
    WithdrawWit,
};
pub use super::sink::{sink_key, sink_seed};
use crate::fq::{Fq, Q};
use crate::ring::{digits, encrypt, keypair, polys, Poly, N};

const M32: u64 = 0xffff_ffff;
/// `C1`'s memo salt as the struct's `bytes16` (L0 review Fable X-1): each `be64` half above `q` at every set, so the
/// statement's words are PQP-0008's reductions, never the bytes
pub const SALT16: [u8; 16] = [
    0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8,
];
const fn be64(b: &[u8; 16], at: usize) -> u64 {
    let (mut x, mut k) = (0u64, 0);
    while k < 8 {
        x = x << 8 | b[at + k] as u64;
        k += 1;
    }
    x
}
/// its statement words (PQP-0008): `be64(salt[0:8]) mod q`, `be64(salt[8:16]) mod q`
pub const SALT: [u64; 2] = [be64(&SALT16, 0) % Q, be64(&SALT16, 8) % Q];
pub const IDX: u32 = 0x0123_4567;
/// the deposit number of the note's label and of the link
pub const N_DEP: u32 = 0x0abc_def1;
/// op 8's deposit number (its label `H_6(N_IN; π)`)
pub const N_IN: u32 = 17;
/// the payout `w` (op 9's amount, op 10's and op 11's digits)
pub const W: u64 = 0x0012_3456_789a;
pub const FEE: u64 = 12_345;
pub const FEE_B: u64 = 777;
pub const FEE_L: u64 = 99;
pub const CHANGE: u64 = 600_000_123_456;
/// op 8's deposit value
pub const VALUE: u64 = 0x0000_1234_5678_9abc;

/// one variant's honest case: the op, the statement (`ctx` and the other header words for the caller to change) and
/// the witness
pub struct Fixture {
    pub op: u8,
    pub stmt: PoolStmt,
    pub wit: Wit,
}

impl Fixture {
    /// the statement's canonical bytes
    pub fn bytes(&self) -> Vec<u8> {
        self.stmt.encode().expect("a canonical statement")
    }
}

/// What an honest case is built for (pqz-pool L2 Task 9, controller Q1 of 2026-12-14): the token's header words, its `π`
/// and sink key `pk_pool`, the payout's and the auditor's keys, and where the script put the note the case spends or
/// completes (its leaf index and siblings, its deposit number, the association leaf's siblings, the depositor). [`At::l0`]
/// is L0's test chain and fixed note: [`honest`] builds with it, so every L0 row is unchanged.
#[derive(Clone)]
pub struct At {
    pub chain_id: [u8; 32],
    pub token: [u8; 20],
    pub chain_uid: [u8; 32],
    pub pi: h::Dom,
    pub pk_pool: Vec<Poly>,
    /// the hidden payout's recipient key and the auditor's (op 10, 11, 12's hidden payout; op 14's `pk_a`)
    pub pk_r: Vec<Poly>,
    pub pk_a: Vec<Poly>,
    /// op 17's tax account's key and its fee payee's (the payee's is `pk_r`)
    pub pk_tax: Vec<Poly>,
    pub pk_fee: Vec<Poly>,
    /// the second auditor's (ops 20 to 22)
    pub pk_c: Vec<Poly>,
    /// the spent note: its leaf index, its 32 siblings, the deposit number of its label (and of the link)
    pub idx: u32,
    pub path: [D8; DEPTH],
    pub n_dep: u32,
    /// the association leaf of `n_dep`: its index and 32 siblings
    pub asp: (u32, [D8; DEPTH]),
    /// the ragequit's depositor word
    pub depositor: [u8; 32],
    /// op 8: its deposit number and the note it completes
    pub n_in: u32,
    pub note_in: NoteInAt,
}

/// op 8's note and the step-1 encryption it is proved against: the value, the precommitment `p`, and the encryption's
/// `(r, e1, e2)` of the sink's ciphertext (step 1's randomness, `pqzl::Enc`'s `r`, `e1`, `e2` of the sink leg)
#[derive(Clone)]
pub struct NoteInAt {
    pub value: u64,
    pub p: D8,
    pub r: Vec<i64>,
    pub e1: Vec<i64>,
    pub e2: Vec<i64>,
}

impl At {
    /// L0's: chain id 1…, token 0x11…, `chainUid` 7…, their `π` and sink key, the fixed note and keys
    pub fn l0() -> At {
        At::of([1; 32], [0x11; 20], [7; 32])
    }

    /// the token's header words with its `π` (`pool_dom`) and sink key (`sink_key`); L0's note, keys and depositor
    pub fn of(chain_id: [u8; 32], token: [u8; 20], chain_uid: [u8; 32]) -> At {
        let mut e2 = vec![0i64; 16];
        e2[3] = 5;
        e2[9] = -7;
        At {
            chain_id,
            token,
            chain_uid,
            pi: h::pool_dom(&chain_uid, &token),
            pk_pool: sink_key(&chain_uid),
            pk_r: keypair(&polys(&small(N, 5, 1)), &polys(&small(N, 7, 1))),
            pk_a: keypair(&polys(&small(N, 6, 1)), &polys(&small(N, 9, 1))),
            pk_tax: keypair(&polys(&small(N, 8, 1)), &polys(&small(N, 11, 1))),
            pk_fee: keypair(&polys(&small(N, 10, 1)), &polys(&small(N, 13, 1))),
            pk_c: keypair(&polys(&small(N, 12, 1)), &polys(&small(N, 15, 1))),
            idx: IDX,
            path: std::array::from_fn(|i| w8(&format!("path{i}"))),
            n_dep: N_DEP,
            asp: (0x89ab, std::array::from_fn(|i| w8(&format!("asp{i}")))),
            depositor: [0x5a; 32],
            n_in: N_IN,
            note_in: NoteInAt {
                value: VALUE,
                p: w8("p"),
                r: small(N, 4, 1),
                e1: small(N, 3, 2),
                e2,
            },
        }
    }
}

/// the honest case of `n`'s variant `f` (letters `n` does not vary on ignored) over the matrix `m`, L0's ([`At::l0`])
pub fn honest(n: PoolName, f: Flags, m: PoolMatrix) -> Fixture {
    honest_at(n, f, m, &At::l0())
}

/// the same, built for `at`
pub fn honest_at(n: PoolName, f: Flags, m: PoolMatrix, at: &At) -> Fixture {
    let f = n.norm(f);
    match n {
        PoolName::NoteIn => note_in(f, m, at),
        PoolName::Withdraw
        | PoolName::WithdrawCommit
        | PoolName::WithdrawHidden
        | PoolName::WithdrawHiddenAud2 => spend(n, f, m, at),
        PoolName::NoteOut | PoolName::NoteOutAud2 => note_out(n, f, m, at),
        PoolName::RagequitPub | PoolName::RagequitHid => ragequit(n, f, m, at),
        PoolName::Link => link(m, at),
        // ops 17 and 22
        _ => tax::Tax::new(n, f.u, m).build(at, tax::Lie::None),
    }
}

/// the note an honest case of `n` spends (ops 9, 10, 12): its value and precommitment `p` under `at`'s `π`; `None` for
/// the ops that spend none (8, 11, 14). Its leaf is `leaf(m, π, H_6(π; at.n_dep), value, 0, p)`.
pub fn spent_note(n: PoolName, f: Flags, m: PoolMatrix, at: &At) -> Option<(u64, D8)> {
    let f = n.norm(f);
    match n {
        PoolName::Withdraw
        | PoolName::WithdrawCommit
        | PoolName::WithdrawHidden
        | PoolName::WithdrawHiddenAud2 => Some(spend_note(n, f, m, &at.pi)),
        PoolName::RagequitPub | PoolName::RagequitHid => Some(rq_note(f, m, &at.pi).0),
        _ => None,
    }
}

pub fn w8(s: &str) -> D8 {
    h::expand(s.as_bytes(), 8).try_into().unwrap()
}

pub fn words(x: &D8) -> [u64; 8] {
    x.map(|f| f.0)
}

pub fn canon(p: &[Poly]) -> Vec<u64> {
    p.iter().flatten().map(|&c| Fq::from_i64(c).0).collect()
}

pub fn v16(p: &Poly) -> [u64; 16] {
    std::array::from_fn(|i| Fq::from_i64(p[i]).0)
}

/// `n` values, every `step`-th `±x` alternately, the rest 0
pub fn small(n: usize, step: usize, x: i64) -> Vec<i64> {
    (0..n)
        .map(|i| match (i % step, i % (2 * step)) {
            (0, 0) => x,
            (0, _) => -x,
            _ => 0,
        })
        .collect()
}

pub fn digits_of(v: u64) -> [u64; 16] {
    digits(v).map(u64::from)
}

pub fn msg(d: [u64; 16]) -> [u8; 16] {
    std::array::from_fn(|i| d[i] as u8)
}

/// `π` of the test chain (`chainUid` 7…, token 0x11…)
pub fn pi() -> h::Dom {
    h::pool_dom(&[7; 32], &[0x11; 20])
}

pub fn keys() -> Keys {
    Keys {
        ask: w8("ask"),
        nk: w8("nk"),
        d_k: w8("d_k"),
    }
}

fn header(n: PoolName, f: Flags, m: PoolMatrix, at: &At) -> Header {
    Header {
        op_tag: op_tag(n, f),
        psid: pool_id(n, m),
        chain_id: at.chain_id,
        token: at.token,
        chain_uid: at.chain_uid,
        ctx: [9; 32],
    }
}

/// a note's leaf `H_1(v_lo, v_hi, β, label, p; π)`
pub fn leaf(m: PoolMatrix, pi: &h::Dom, label: &D8, v: u64, beta: u64, p: &D8) -> D8 {
    let msg: Vec<Fq> = [Fq(v & M32), Fq(v >> 32), Fq(beta)]
        .into_iter()
        .chain(*label)
        .chain(*p)
        .collect();
    h::sponge(m, h::TAG_LEAF, pi, &msg)
}

/// the payout's encryption of `d` to `pk_R` and, `U1`, the auditor with one `(r, e1)`: `(pk_R, pk_a, u, v_R, v_a)` and
/// the witness
#[allow(clippy::type_complexity)]
pub fn out(
    d: [u64; 16],
    u1: bool,
) -> (
    Vec<u64>,
    Option<Vec<u64>>,
    Vec<u64>,
    [u64; 16],
    Option<[u64; 16]>,
    OutWit,
) {
    out_to(d, u1, &At::l0())
}

/// [`out`] to `at`'s `pk_r` and `pk_a`
#[allow(clippy::type_complexity)]
pub fn out_to(
    d: [u64; 16],
    u1: bool,
    at: &At,
) -> (
    Vec<u64>,
    Option<Vec<u64>>,
    Vec<u64>,
    [u64; 16],
    Option<[u64; 16]>,
    OutWit,
) {
    let (pk_r, pk_a) = (&at.pk_r, &at.pk_a);
    let (r, e1) = (small(N, 4, 1), small(N, 3, 2));
    let (mut e2_r, mut e2_a) = (vec![0i64; 16], vec![0i64; 16]);
    e2_r[2] = 9;
    e2_a[5] = -11;
    let (u, vr) = encrypt(
        &[pk_r],
        &[msg(d)],
        &polys(&r),
        &polys(&e1),
        std::slice::from_ref(&e2_r),
    );
    let (_, va) = encrypt(
        &[pk_a],
        &[msg(d)],
        &polys(&r),
        &polys(&e1),
        std::slice::from_ref(&e2_a),
    );
    let w = OutWit {
        digits: d,
        r,
        e1,
        e2_r,
        e2_a: u1.then_some(e2_a),
        e2_c: None,
    };
    (
        canon(pk_r),
        u1.then(|| canon(pk_a)),
        canon(&u),
        v16(&vr[0]),
        u1.then(|| v16(&va[0])),
        w,
    )
}

/// [`out_to`]'s witness and copy completed for the second auditor (ops 20 and 21): the same digits under `at`'s `pk_c` and the same
/// `(r, e1)`
fn second(o: &mut OutWit, at: &At) -> SecondCopy {
    let mut e2 = vec![0i64; 16];
    e2[8] = 13;
    let (r, e1) = (polys(&o.r), polys(&o.e1));
    let v = encrypt(
        &[&at.pk_c],
        &[msg(o.digits)],
        &r,
        &e1,
        std::slice::from_ref(&e2),
    )
    .1;
    o.e2_c = Some(e2);
    SecondCopy {
        pk_c: canon(&at.pk_c),
        v_c: v16(&v[0]),
    }
}

/// ops 9 and 10's note: its value (the payout, the fees, the change) and `p` under the test keys
fn spend_note(n: PoolName, f: Flags, m: PoolMatrix, pi: &h::Dom) -> (u64, D8) {
    let (z6, keys) = ([Fq::ZERO; 6], keys());
    let step_a = n == PoolName::WithdrawCommit;
    let (fee_b, fee_l) = (if step_a { FEE_B } else { 0 }, if f.l { FEE_L } else { 0 });
    let a = h::tcompress(m, h::TAG_ADDR, &z6, &keys.o(m), &keys.d_k);
    (
        W + FEE + fee_b + fee_l + CHANGE,
        h::tcompress(m, h::TAG_PRE, pi, &a, &w8("rho")),
    )
}

/// ops 9 and 10: a `β = 0` note at `at.idx` spent under the test keys, its change kept
fn spend(n: PoolName, f: Flags, m: PoolMatrix, at: &At) -> Fixture {
    let (pi, keys) = (at.pi, keys());
    let (rho, rho2, rho_l, rho_w) = (w8("rho"), w8("rho2"), w8("rho_l"), w8("rho_w"));
    let label = h::sponge(m, h::TAG_LABEL, &pi, &[Fq(u64::from(at.n_dep))]);
    let asp_idx = at.asp.0;
    let step_a = n == PoolName::WithdrawCommit;
    let hidden = n.op() != PoolName::Withdraw.op();
    let (fee_b, fee_l) = (if step_a { FEE_B } else { 0 }, if f.l { FEE_L } else { 0 });
    let (v, p) = spend_note(n, f, m, &pi);
    let a = h::tcompress(m, h::TAG_ADDR, &[Fq::ZERO; 6], &keys.o(m), &keys.d_k);
    let path = at.path;
    let root = h::root_of(m, &leaf(m, &pi, &label, v, 0, &p), at.idx, &path);
    let nf = if f.c {
        h::sponge(m, h::TAG_NF, &h::nf_dom(&pi, at.idx), &rho)
    } else {
        h::nf_lineage(m, &pi, at.idx, &keys.nk, &rho)
    };
    let p2 = h::tcompress(m, h::TAG_PRE, &pi, &a, &rho2);
    let change_leaf = leaf(m, &pi, &label, CHANGE, 0, &p2);
    let v_memo_salt = f.c.then(|| {
        let pad = h::tcompress(m, h::TAG_PAD, &h::pad_dom(&pi, SALT.map(Fq)), &rho2, &nf);
        let memo = [(Fq(CHANGE & M32) + pad[0]).0, (Fq(CHANGE >> 32) + pad[1]).0];
        (memo, SALT)
    });
    let asp_path = at.asp.1;
    let asp_root = h::root_of(
        m,
        &h::sponge(m, h::TAG_ASP, &pi, &label),
        asp_idx,
        &asp_path,
    );
    let cw = h::sponge(
        m,
        h::TAG_CW,
        &pi,
        &[&[Fq(W & M32), Fq(W >> 32)][..], &rho_w].concat(),
    );
    let mut nw = [Fq::ZERO; 8];
    nw[0] = Fq(u64::from(at.n_dep));
    let lc = h::tcompress(m, h::TAG_LINK, &pi, &rho_l, &nw);
    let (body, o) = if hidden {
        let (pk_r, pk_a, u, v_r, v_a, mut o) = out_to(digits_of(W), f.u, at);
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
        let body = if n.aud2() {
            Body::WithdrawHiddenAud2(body, second(&mut o, at))
        } else {
            Body::WithdrawHidden(body)
        };
        (body, Some(o))
    } else {
        let body = Body::Withdraw(Withdraw {
            pi: pi.map(|f| f.0),
            root: words(&root),
            asp_root: f.a.then(|| words(&asp_root)),
            nf: words(&nf),
            change_leaf: words(&change_leaf),
            v_memo_salt,
            amount: if step_a {
                Amount::Commit {
                    cw: words(&cw),
                    fee_b,
                }
            } else {
                Amount::Public(W)
            },
            fee: FEE,
            link: f.l.then(|| (words(&lc), fee_l)),
        });
        (body, None)
    };
    let wit = WithdrawWit {
        keys,
        rho,
        v,
        beta: 0,
        label,
        idx: at.idx,
        path,
        asp: (f.a && !hidden).then_some((asp_idx, asp_path)),
        change_v: CHANGE,
        change: ChangeWit::Kept { rho2 },
        link: (f.l && !hidden).then_some((at.n_dep, rho_l)),
        cw: step_a.then_some((W, rho_w)),
        out: o,
    };
    Fixture {
        op: n.op(),
        stmt: PoolStmt {
            header: header(n, f, m, at),
            body,
        },
        wit: Wit::Withdraw(wit),
    }
}

/// op 8: a `β = 0` deposit of `at.note_in.value` (L0: `VALUE`), its digits encrypted to `at`'s `pk_pool` (PQP-0005's
/// sink key; L0 review group 10: the step-1 ciphertext of notes.json, never a key of known short vectors)
fn note_in(f: Flags, m: PoolMatrix, at: &At) -> Fixture {
    let (pi, pk, ni) = (at.pi, &at.pk_pool, &at.note_in);
    let (r, e1, e2) = (ni.r.clone(), ni.e1.clone(), ni.e2.clone());
    let d = digits_of(ni.value);
    let (u, vs) = encrypt(
        &[pk],
        &[msg(d)],
        &polys(&r),
        &polys(&e1),
        std::slice::from_ref(&e2),
    );
    let p = ni.p;
    let label = h::sponge(m, h::TAG_LABEL, &pi, &[Fq(u64::from(at.n_in))]);
    let c = h::tcompress(m, h::TAG_COMMIT, &pi, &p, &[Fq::ZERO; 8]);
    let cm = leaf(m, &pi, &label, ni.value, 0, &p);
    let body = Body::NoteIn(NoteIn {
        pi: pi.map(|f| f.0),
        label: words(&label),
        c: words(&c),
        cm: words(&cm),
        pk_pool: canon(pk),
        u: canon(&u),
        v_t: v16(&vs[0]),
    });
    let wit = NoteInWit {
        r,
        e1,
        e2,
        digits: d,
        beta: 0,
        p,
    };
    Fixture {
        op: PoolName::NoteIn.op(),
        stmt: PoolStmt {
            header: header(PoolName::NoteIn, f, m, at),
            body,
        },
        wit: Wit::NoteIn(wit),
    }
}

/// ops 11 and 20: step B's payout of `W` under `cw`
fn note_out(n: PoolName, f: Flags, m: PoolMatrix, at: &At) -> Fixture {
    let pi = at.pi;
    let rho_w = w8("rho_w");
    let cw = h::sponge(
        m,
        h::TAG_CW,
        &pi,
        &[&[Fq(W & M32), Fq(W >> 32)][..], &rho_w].concat(),
    );
    let (pk_r, pk_a, u, v_r, v_a, mut o) = out_to(digits_of(W), f.u, at);
    let body = NoteOut {
        pi: pi.map(|f| f.0),
        cw: words(&cw),
        pk_r,
        pk_a,
        u,
        v_r,
        v_a,
    };
    let body = if n.aud2() {
        Body::NoteOutAud2(body, second(&mut o, at))
    } else {
        Body::NoteOut(body)
    };
    Fixture {
        op: n.op(),
        stmt: PoolStmt {
            header: header(n, f, m, at),
            body,
        },
        wit: Wit::NoteOut(NoteOutWit { rho_w, out: o }),
    }
}

/// op 12's note: `W` and `p` (`CREATOR`: of a plain address; `LINEAGE`: of the test keys), with that address
fn rq_note(f: Flags, m: PoolMatrix, pi: &h::Dom) -> ((u64, D8), D8) {
    let (z6, keys) = ([Fq::ZERO; 6], keys());
    let a = if f.c {
        w8("an address")
    } else {
        h::tcompress(m, h::TAG_ADDR, &z6, &keys.o(m), &keys.d_k)
    };
    ((W, h::tcompress(m, h::TAG_PRE, pi, &a, &w8("rho"))), a)
}

/// op 12: the opening of a `β = 0` note of `W` at `at.idx`, paid out public or hidden
fn ragequit(n: PoolName, f: Flags, m: PoolMatrix, at: &At) -> Fixture {
    let (pi, keys) = (at.pi, keys());
    let rho = w8("rho");
    let label = h::sponge(m, h::TAG_LABEL, &pi, &[Fq(u64::from(at.n_dep))]);
    let ((_, p), a) = rq_note(f, m, &pi);
    let cm = leaf(m, &pi, &label, W, 0, &p);
    let nf = if f.c {
        h::sponge(m, h::TAG_NF, &h::nf_dom(&pi, at.idx), &rho)
    } else {
        h::nf_lineage(m, &pi, at.idx, &keys.nk, &rho)
    };
    let (payout, o) = if n == PoolName::RagequitHid {
        let (pk_d, pk_a, u, v_d, v_a, o) = out_to(digits_of(W), f.u, at);
        (
            Payout::Hidden {
                pk_d,
                pk_a,
                u,
                v_d,
                v_a,
            },
            Some(o),
        )
    } else {
        (Payout::Public(W), None)
    };
    let body = Body::Ragequit(Ragequit {
        depositor: at.depositor,
        pi: pi.map(|f| f.0),
        idx: at.idx,
        cm: words(&cm),
        label: words(&label),
        nf: words(&nf),
        payout,
    });
    let wit = RagequitWit {
        v: W,
        beta: 0,
        rho,
        owner: if f.c {
            Owner::Addr(a)
        } else {
            Owner::Keys(keys)
        },
        out: o,
    };
    Fixture {
        op: n.op(),
        stmt: PoolStmt {
            header: header(n, f, m, at),
            body,
        },
        wit: Wit::Ragequit(wit),
    }
}

/// op 14: the link of deposit `at.n_dep` (L0: `N_DEP`) to `at.pk_a`
fn link(m: PoolMatrix, at: &At) -> Fixture {
    let (pi, pk_a) = (at.pi, &at.pk_a);
    let (r, e1) = (small(N, 4, 1), small(N, 3, 2));
    let mut e2 = vec![0i64; 16];
    e2[11] = 3;
    let d = digits_of(u64::from(at.n_dep));
    let (u, vl) = encrypt(
        &[pk_a],
        &[msg(d)],
        &polys(&r),
        &polys(&e1),
        std::slice::from_ref(&e2),
    );
    let rho_l = w8("rho_l");
    let mut nw = [Fq::ZERO; 8];
    nw[0] = Fq(u64::from(at.n_dep));
    let lc = h::tcompress(m, h::TAG_LINK, &pi, &rho_l, &nw);
    let body = Body::Link(Link {
        pi: pi.map(|f| f.0),
        link_commit: words(&lc),
        pk_a: canon(pk_a),
        u_l: canon(&u),
        v_l: v16(&vl[0]),
    });
    let f = Flags {
        a: false,
        c: false,
        l: false,
        u: false,
    };
    Fixture {
        op: PoolName::Link.op(),
        stmt: PoolStmt {
            header: header(PoolName::Link, f, m, at),
            body,
        },
        wit: Wit::Link(LinkWit {
            digits: d,
            rho_l,
            r,
            e1,
            e2,
        }),
    }
}
