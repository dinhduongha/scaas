// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What the group tests of the two taxed routes share: what a seed opens, what two ciphertexts of one mask show, and the
//! related keys of PTX-0033. UNAUDITED.
#![allow(dead_code)]
use pqz_ffi::pqzl::{self, PK_BYTES};
use pqz_ffi::selftest::digits;
use pqz_ffi::stmt::{read_coeffs, write_coeffs, DELTA, Q};
use pqz_ffi::tax_enc::{grp_seed, Leg};

pub type Pk = Box<[u8; PK_BYTES]>;

/// What the holder of a group seed reads: the digits of `v` when the seed gives the group's `u` and `v` is the key's leg.
pub fn opens(
    seed: &[u8; 32],
    keys: &[&[u8; PK_BYTES]],
    at: usize,
    u: &[u8; PK_BYTES],
    v: &[u8; 128],
) -> Option<[u8; 16]> {
    let e = pqzl::enc(keys, &vec![[0; 16]; keys.len()], seed)?;
    if e.u[..] != u[..] {
        return None;
    }
    let (x, x0) = (coeffs(v), coeffs(&e.vs[at]));
    let mut d = [0u8; 16];
    for i in 0..16 {
        let t = (x[i] + Q - x0[i]) % Q;
        if t % DELTA as u64 != 0 || t / DELTA as u64 > 15 {
            return None;
        }
        d[i] = (t / DELTA as u64) as u8;
    }
    Some(d)
}

fn coeffs(b: &[u8]) -> Vec<u64> {
    let mut c = vec![0; b.len() / 8];
    read_coeffs(b, &mut c).expect("canonical");
    c
}

fn bytes(c: &[u64]) -> Pk {
    let mut b = Vec::new();
    write_coeffs(c, &mut b).expect("canonical");
    b.into_boxed_slice().try_into().expect("a key's length")
}

/// The noise of a difference of two ciphertexts under one mask, far under DELTA: an unrelated pair passes at a coefficient
/// with a chance of about NOISE / DELTA.
const NOISE: i128 = 1 << 20;

/// The digit differences `d_i - d'_i` read from two published ciphertexts: `None` where the noise is not small.
pub fn differences(v: &[u8; 128], w: &[u8; 128]) -> [Option<i64>; 16] {
    let (x, y) = (coeffs(v), coeffs(w));
    core::array::from_fn(|i| {
        let t = (x[i] as i128 - y[i] as i128).rem_euclid(Q as i128);
        let t = if t > Q as i128 / 2 { t - Q as i128 } else { t };
        let d = (t + (DELTA as i128 / 2) * t.signum()) / DELTA as i128;
        ((t - d * DELTA as i128).abs() < NOISE && d.abs() < 16).then_some(d as i64)
    })
}

pub fn want(a: u64, b: u64) -> [Option<i64>; 16] {
    let (a, b) = (digits(a), digits(b));
    core::array::from_fn(|i| Some(a[i] as i64 - b[i] as i64))
}

/// The seeds a holder of `held` can make for a group: the seed itself and every derivation of this crate from it.
pub fn reachable(held: &[u8; 32], legs: &[Leg]) -> Vec<[u8; 32]> {
    let mut v = vec![*held];
    for g in 0..4 {
        v.push(grp_seed(held, g, legs));
        v.push(pqzl::enc_group_seed(held, g as usize));
    }
    v
}

/// `pk` plus one in each polynomial's constant coefficient: a key no secret is known for
pub fn near(pk: &Pk) -> Pk {
    let mut x = coeffs(&pk[..]);
    x.iter_mut().step_by(64).for_each(|x| *x = (*x + 1) % Q);
    bytes(&x)
}

/// `X^-16 pk`, per ring element of degree 64: coefficient `i` is `a[i + 16]`, or `-a[i - 48]`
pub fn turned(pk: &Pk) -> Pk {
    let x: Vec<u64> = coeffs(&pk[..])
        .chunks(64)
        .flat_map(|p| {
            (0..64).map(|i| {
                if i < 48 {
                    p[i + 16]
                } else {
                    (Q - p[i - 48]) % Q
                }
            })
        })
        .collect();
    bytes(&x)
}
