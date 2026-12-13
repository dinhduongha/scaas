// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Poseidon (Grassi et al., USENIX Security 2021) over BLS12-381 `Fr`: t = 3, x^5, R_F = 8, R_P = 57, the reference
//! constants of `poseidonperm_x5_255_3.sage` (`poseidon_consts.rs`).

use crate::poseidon_consts::{MDS, RC};
use ark_bls12_381::Fr;
use ark_ff::{Field, PrimeField};
use std::sync::OnceLock;

pub const T: usize = 3;
pub const R_F: usize = 8;
pub const R_P: usize = 57;

/// Domain tags, carried in the capacity element (`hash2`).
pub const TAG_OWNER: u64 = 1;
pub const TAG_PAIR: u64 = 2;
pub const TAG_LEAF: u64 = 3;
pub const TAG_NF: u64 = 4;
pub const TAG_NODE: u64 = 5;

pub struct Params {
    pub rc: Vec<Fr>,
    pub mds: [[Fr; T]; T],
}

fn fr(h: &str) -> Fr {
    Fr::from_be_bytes_mod_order(&hex::decode(h).expect("constant hex"))
}

pub fn params() -> &'static Params {
    static P: OnceLock<Params> = OnceLock::new();
    P.get_or_init(|| Params {
        rc: RC.iter().map(|h| fr(h)).collect(),
        mds: MDS.map(|row| row.map(fr)),
    })
}

/// Round `r` is a full round (the first and last `R_F / 2`), else partial.
pub fn is_full(r: usize) -> bool {
    !(R_F / 2..R_F / 2 + R_P).contains(&r)
}

/// The reference permutation: per round, add the constants, the S-box (all three words in a full round, word 0 in a
/// partial round), then `MDS · state`.
pub fn perm(mut s: [Fr; T]) -> [Fr; T] {
    let p = params();
    for r in 0..R_F + R_P {
        for (i, w) in s.iter_mut().enumerate() {
            *w += p.rc[r * T + i];
        }
        let full = is_full(r);
        for (i, w) in s.iter_mut().enumerate() {
            if full || i == 0 {
                *w = w.pow([5u64]);
            }
        }
        s = mix(&p.mds, &s);
    }
    s
}

pub fn mix(m: &[[Fr; T]; T], s: &[Fr; T]) -> [Fr; T] {
    core::array::from_fn(|i| (0..T).map(|j| m[i][j] * s[j]).sum())
}

/// Two-to-one compression with a domain tag: `perm([tag, x, y])[1]`.
pub fn hash2(tag: u64, x: Fr, y: Fr) -> Fr {
    perm([Fr::from(tag), x, y])[1]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reference KAT (`test_vectors.txt`, `poseidonperm_x5_255_3`): input [0, 1, 2].
    #[test]
    fn test_kat_x5_255_3() {
        let out = perm([Fr::from(0u64), Fr::from(1u64), Fr::from(2u64)]);
        assert_eq!(
            out,
            [
                fr("28ce19420fc246a05553ad1e8c98f5c9d67166be2c18e9e4cb4b4e317dd2a78a"),
                fr("51f3e312c95343a896cfd8945ea82ba956c1118ce9b9859b6ea56637b4b1ddc4"),
                fr("3b2b69139b235626a0bfb56c9527ae66a7bf486ad8c11c14d1da0c69bbe0f79a"),
            ]
        );
    }
}
