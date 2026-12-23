// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `R_NOTE_OUT_TAX`, the taxed step B (size measurement, UNAUDITED): `cw` opens to `w = N + T (+ F)`, one ciphertext per
//! leg (and its auditor copy), and the bound rows of PTX-0023 (docs/research/2026-12-22-pqz-scalar-tax.md, sections 4.6
//! and 6.7). Built from the crate's own pool builder, gadgets, prover and verifier (`pqzh_ligero::pool`, layout L3), so a
//! row counted here is a production row. The statement's byte layout is this file's proposal: op 11's words, the twelve
//! words of the rule block, then the keys and the ciphertexts.

use pqzh_ligero::fq::Fq;
use pqzh_ligero::ligero::{prove_circuit, verify_circuit, Why};
use pqzh_ligero::pool::cs::{Layout, B, V};
use pqzh_ligero::pool::gadgets::{
    conserve, digits16, enc_leg, enc_short, eq_pub8, frees8, konst6, limb, sponge,
};
use pqzh_ligero::pool::{self as h, Dom, PoolMatrix, D8};
use pqzh_ligero::ring::{centre, digits, encrypt, keypair, polys, xinv, Poly, N};
use pqzh_ligero::set::{BETA_2, BETA_E, BETA_S};
use pqzh_ligero::transcript::Seed;
use pqzh_ligero::Params;

/// a free op byte of the transcript (the spike's own; no product op)
pub const OP: u8 = 0x74;
/// parts per million: the denominator of every rate
pub const PPM: u64 = 1_000_000;
/// the carries of the rate rows: `k + 2^21` in 22 bits (PTX-0023)
const RATE_CARRY: (usize, i64) = (22, 1 << 21);
/// the borrow of a plain difference: `k + 1` in one bit
const UNIT_CARRY: (usize, i64) = (1, 1);

/// the rows that bound the tax
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaxRows {
    /// none (the encryptions and the sum only)
    None,
    /// rows L and U over four public words: T1, T2 with and without the upper bound, T3
    General,
    /// row L only (a relation that offers T2 without `ρ_max` and T3)
    Lower,
    /// the note's rows 8-9: `T = floor(ρ N / 10^6)` only (a relation that offers T1 alone)
    Exact,
    /// the note's row 15: `T >= T_min` only (a relation that offers T3 alone)
    Floor,
}

/// the rows that bound the hidden fee
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeeRows {
    None,
    /// row F over two public words: fee modes (c) and (d)
    General,
    /// `F >= F_min` only (a relation that offers mode (c) alone)
    Floor,
}

/// the shape of a relation: everything the row count may depend on
#[derive(Clone, Copy, Debug)]
pub struct Form {
    /// the legs of each randomness group, in leg order: `[2]`, `[3]` or `[2, 1]`
    pub groups: &'static [usize],
    pub aud: bool,
    pub tax: TaxRows,
    pub min: bool,
    pub fee: FeeRows,
    pub m: PoolMatrix,
}

impl Form {
    /// the general relation: rows L, U and M, and row F with a fee leg
    pub fn new(groups: &'static [usize], aud: bool) -> Form {
        let three = groups.iter().sum::<usize>() == 3;
        Form {
            groups,
            aud,
            tax: TaxRows::General,
            min: true,
            fee: if three {
                FeeRows::General
            } else {
                FeeRows::None
            },
            m: PoolMatrix::Mds,
        }
    }
    pub fn legs(&self) -> usize {
        self.groups.iter().sum()
    }
}

/// the public numbers of the rule block (the parties, `payId` and `envHash` are in no row)
#[derive(Clone, Copy, Debug, Default)]
pub struct Words {
    pub rate_lo: u64,
    pub floor: u64,
    pub rate_hi: u64,
    pub cap: u64,
    pub min_amt: u64,
    pub fee_rate: u64,
    pub fee_floor: u64,
}

pub struct Stmt {
    pub form: Form,
    pub words: Words,
    pi: Dom,
    cw: D8,
    pks: Vec<Vec<Poly>>,
    pk_a: Vec<Poly>,
    us: Vec<Vec<Poly>>,
    /// per leg `v` and, with the auditor, its copy
    vs: Vec<(Poly, Poly)>,
}

pub struct Wit {
    /// the legs' digits
    dig: Vec<[u64; 16]>,
    rho_w: D8,
    /// what `cw` opens to
    w: u64,
    /// per group `(r, e1)`
    short: Vec<(Vec<i64>, Vec<i64>)>,
    /// per leg `e2` and the auditor copy's
    e2: Vec<(Vec<i64>, Vec<i64>)>,
}

/// one deviation of a cheating prover, everything else honest
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lie {
    None,
    /// `cw` opens to one unit more than the legs' sum
    Sum,
    /// leg `j`'s ciphertext encrypts another amount than the rows read
    Leg(usize),
    /// leg `j`'s auditor copy encrypts another amount
    Copy(usize),
    /// group `g`'s `u` under another `r`
    U(usize),
}

fn small(step: usize, x: i64) -> Vec<i64> {
    (0..N)
        .map(|i| match (i % step, i % (2 * step)) {
            (0, 0) => x,
            (0, _) => -x,
            _ => 0,
        })
        .collect()
}

fn w8(s: &str) -> D8 {
    h::expand(s.as_bytes(), 8).try_into().unwrap()
}

/// the statement and the witness of a payment of `amounts` (`N, T` or `N, T, F`)
pub fn fixture(form: Form, words: Words, amounts: &[u64], lie: Lie) -> (Stmt, Wit) {
    assert_eq!(amounts.len(), form.legs());
    let pi = h::pool_dom(&[7; 32], &[0x11; 20]);
    let rho_w = w8("rho_w");
    let w = amounts.iter().sum::<u64>() + u64::from(lie == Lie::Sum);
    let msg: Vec<Fq> = [Fq(w & 0xffff_ffff), Fq(w >> 32)]
        .into_iter()
        .chain(rho_w)
        .collect();
    let cw = h::sponge(form.m, h::TAG_CW, &pi, &msg);
    let key = |i: usize| keypair(&polys(&small(5 + i, 1)), &polys(&small(7 + i, 1)));
    let pks: Vec<_> = (0..form.legs()).map(key).collect();
    let pk_a = key(9);
    let (mut us, mut vs, mut short, mut e2s) = (vec![], vec![], vec![], vec![]);
    let mut j = 0;
    for (g, &n) in form.groups.iter().enumerate() {
        let (r, e1) = (small(4 + g, 1), small(3 + g, 2));
        for win in 0..n {
            let e2 = |x: i64| (0..16).map(|i| if i == j { x } else { 0 }).collect();
            let (e, ea): (Vec<i64>, Vec<i64>) = (e2(9), e2(-11));
            let pkw: Vec<Poly> = pk_a.iter().map(|p| xinv(p, 16 * win)).collect();
            let enc = |pk: &Vec<Poly>, other: bool, e: &Vec<i64>| {
                let d = digits(amounts[j] + u64::from(other));
                encrypt(
                    &[pk],
                    &[d],
                    &polys(&r),
                    &polys(&e1),
                    std::slice::from_ref(e),
                )
                .1[0]
            };
            vs.push((
                enc(&pks[j], lie == Lie::Leg(j), &e),
                enc(&pkw, lie == Lie::Copy(j), &ea),
            ));
            e2s.push((e, ea));
            j += 1;
        }
        let mut ru = r.clone();
        ru[0] += i64::from(lie == Lie::U(g));
        us.push(encrypt(&[], &[], &polys(&ru), &polys(&e1), &[]).0);
        short.push((r, e1));
    }
    let dig = amounts.iter().map(|&a| digits(a).map(u64::from)).collect();
    let s = Stmt {
        form,
        words,
        pi,
        cw,
        pks,
        pk_a,
        us,
        vs,
    };
    let w = Wit {
        dig,
        rho_w,
        w,
        short,
        e2: e2s,
    };
    (s, w)
}

/// an integer of `bits` boolean slots, less `off`, as a linear form (no slot of its own)
fn bits(b: &mut B, v: i64, (bits, off): (usize, i64)) -> V {
    let w = (v + off) as u64;
    let mut s = V::konst(Fq::from_i64(-off));
    for i in 0..bits {
        s = s.add(&b.bit(Fq((w >> i) & 1)).scale(Fq(1 << i)));
    }
    s
}

/// `sum a[i] 16^i = sum s[i] 16^i` over the integers with `s[i]` in `[0, 16)` for `i < nd` and 0 above: per position
/// `a[i] + k[i-1] = s[i] + 16 k[i]`, no carry in or out. So the left sum is not negative (and below `16^nd`)
fn nonneg(b: &mut B, a: &[V], nd: usize, carry: (usize, i64)) -> Vec<V> {
    let (mut k, mut kv) = (V::konst(Fq::ZERO), 0i64);
    let mut out = vec![];
    for (i, ai) in a.iter().enumerate() {
        let t = centre(ai.v.0) + kv;
        let mut rhs = V::konst(Fq::ZERO);
        if i < nd {
            let s = bits(b, t.rem_euclid(16), (4, 0));
            rhs = s.clone();
            out.push(s);
        }
        let lhs = ai.add(&k);
        kv = t.div_euclid(16);
        k = V::konst(Fq::ZERO);
        if i + 1 < a.len() {
            k = bits(b, kv, carry);
        }
        let rhs = rhs.add(&k.scale(Fq(16)));
        b.eq(&lhs, &rhs);
    }
    out
}

/// position `i` of a public number, base 16
fn dg(x: u64, i: usize) -> Fq {
    Fq(if i < 16 { (x >> (4 * i)) & 15 } else { 0 })
}

/// `x - y` per position, `x` a leg's digits, `y` public
fn less(x: &[V; 16], y: u64) -> Vec<V> {
    (0..16).map(|i| x[i].addc(-dg(y, i))).collect()
}

/// rows L and F: `10^6 x + (10^6 - 1) >= rate n + 10^6 floor`
fn lower(b: &mut B, x: &[V; 16], n: &[V; 16], rate: u64, floor: u64) {
    let a: Vec<V> = (0..22)
        .map(|i| {
            let k = dg(PPM - 1, i) - Fq(PPM) * dg(floor, i);
            match i < 16 {
                true => x[i].lin(Fq(PPM), &n[i], -Fq(rate)).addc(k),
                false => V::konst(k),
            }
        })
        .collect();
    nonneg(b, &a, 22, RATE_CARRY);
}

/// row U: `rate n + 10^6 cap >= 10^6 x`
fn upper(b: &mut B, x: &[V; 16], n: &[V; 16], rate: u64, cap: u64) {
    let a: Vec<V> = (0..22)
        .map(|i| match i < 16 {
            true => n[i]
                .lin(Fq(rate), &x[i], -Fq(PPM))
                .addc(Fq(PPM) * dg(cap, i)),
            false => V::konst(Fq::ZERO),
        })
        .collect();
    nonneg(b, &a, 22, RATE_CARRY);
}

/// the circuit of `s`, over `w` or (the verifier) zeros of its shape
pub fn build(s: &Stmt, w: Option<&Wit>, ell: usize) -> B {
    let f = &s.form;
    let zero;
    let w = match w {
        Some(w) => w,
        None => {
            zero = Wit {
                dig: vec![[0; 16]; f.legs()],
                rho_w: [Fq::ZERO; 8],
                w: 0,
                short: vec![(vec![0; N], vec![0; N]); f.groups.len()],
                e2: vec![(vec![0; 16], vec![0; 16]); f.legs()],
            };
            &zero
        }
    };
    let mut b: B = B::new(ell, Layout::L3);
    b.honest = false;
    let b_ = &mut b;
    let (mut d, mut limbs) = (vec![], vec![]);
    for (g, &n) in f.groups.iter().enumerate() {
        let rv = enc_short(b_, &s.us[g], &w.short[g].0, &w.short[g].1);
        for win in 0..n {
            let j = d.len();
            let x: [V; 16] = std::array::from_fn(|i| b_.free(Fq(w.dig[j][i])));
            limbs.push(digits16(b_, &x));
            enc_leg(b_, &s.pks[j], &s.vs[j].0, &rv, &w.e2[j].0, &x);
            if f.aud {
                let pk: Vec<Poly> = s.pk_a.iter().map(|p| xinv(p, 16 * win)).collect();
                enc_leg(b_, &pk, &s.vs[j].1, &rv, &w.e2[j].1, &x);
            }
            d.push(x);
        }
    }
    // cw opens to w = N + T (+ F), exactly, below 2^64
    let wl = [limb(b_, Fq(w.w & 0xffff_ffff)), limb(b_, Fq(w.w >> 32))];
    conserve(b_, &limbs, &wl);
    let rho = frees8(b_, &w.rho_w);
    let msg: Vec<V> = wl.iter().chain(&rho).cloned().collect();
    let c = sponge(b_, f.m, h::TAG_CW, &konst6(&s.pi), &msg);
    eq_pub8(b_, &c, &s.cw);
    let q = &s.words;
    match f.tax {
        TaxRows::None => {}
        TaxRows::General => {
            lower(b_, &d[1], &d[0], q.rate_lo, q.floor);
            upper(b_, &d[1], &d[0], q.rate_hi, q.cap);
        }
        TaxRows::Lower => lower(b_, &d[1], &d[0], q.rate_lo, q.floor),
        TaxRows::Exact => {
            let a: Vec<V> = (0..16)
                .map(|i| d[0][i].lin(Fq(q.rate_lo), &d[1][i], -Fq(PPM)))
                .collect();
            let g = nonneg(b_, &a, 5, RATE_CARRY);
            let c: Vec<V> = (0..5)
                .map(|i| g[i].scale(-Fq::ONE).addc(dg(PPM - 1, i)))
                .collect();
            nonneg(b_, &c, 5, UNIT_CARRY);
        }
        TaxRows::Floor => {
            nonneg(b_, &less(&d[1], q.floor), 16, UNIT_CARRY);
        }
    }
    if f.min {
        nonneg(b_, &less(&d[0], q.min_amt), 16, UNIT_CARRY);
    }
    match f.fee {
        FeeRows::None => {}
        FeeRows::General => lower(b_, &d[2], &d[0], q.fee_rate, q.fee_floor),
        FeeRows::Floor => {
            nonneg(b_, &less(&d[2], q.fee_floor), 16, UNIT_CARRY);
        }
    }
    b
}

impl Stmt {
    /// the statement: op 11's header (six 32-byte words), `π`, `cw`; the rule block (twelve 32-byte words); the keys, each
    /// `u`, each `v` (a `be8` word per coefficient)
    pub fn bytes(&self) -> Vec<u8> {
        let mut o = vec![0x22; 6 * 32];
        let mut fq = |x: &[Fq]| x.iter().for_each(|x| o.extend(x.0.to_be_bytes()));
        fq(&self.pi);
        fq(&self.cw);
        let q = &self.words;
        let party = |i: u8, on: bool| if on { [i; 32] } else { [0; 32] };
        for i in 1..=3u8 {
            o.extend(party(i, (i as usize) <= self.form.legs()));
        }
        for x in [
            q.rate_lo,
            q.floor,
            q.rate_hi,
            q.cap,
            q.min_amt,
            q.fee_rate,
            q.fee_floor,
        ] {
            o.extend([0; 24]);
            o.extend(x.to_be_bytes());
        }
        o.extend([0x33; 64]); // payId, envHash
        let mut put = |p: &[i64]| {
            p.iter()
                .for_each(|&c| o.extend(Fq::from_i64(c).0.to_be_bytes()))
        };
        self.pks.iter().flatten().for_each(|p| put(p));
        if self.form.aud {
            self.pk_a.iter().for_each(|p| put(p));
        }
        self.us.iter().flatten().for_each(|p| put(p));
        for (v, va) in &self.vs {
            put(&v[..16]);
            if self.form.aud {
                put(&va[..16]);
            }
        }
        o
    }
}

/// a proof without the honest prover's witness check (a cheating witness reaches the proof system)
pub fn prove(s: &Stmt, w: &Wit) -> Vec<u8> {
    let p = Params::proven();
    let b = build(s, Some(w), p.ell);
    let c = b.circuit();
    let seed = crate::run::seed();
    prove_circuit(&c, Seed::Pool, OP, &s.bytes(), b.rows(), seed, &p, false).expect("proves")
}

/// the crate's verifier over the circuit built from the statement alone; `None` = valid
pub fn verify(s: &Stmt, proof: &[u8]) -> Option<Why> {
    let p = Params::proven();
    let b = build(s, None, p.ell);
    let c = b.circuit();
    verify_circuit(&c, Seed::Pool, OP, &s.bytes(), proof, &p).expect("memory")
}

const _: () = assert!(BETA_2 * BETA_2 > 11 * 11 && BETA_S * BETA_S > N / 4);
const _: () = assert!(BETA_E * BETA_E > 4 * (N / 3 + 1));
