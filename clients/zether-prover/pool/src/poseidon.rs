// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0027: Poseidon (Grassi et al., USENIX Security 2021) over BLS12-381 `Fr`: t = 3, x^5, R_F = 8, R_P = 57, the
//! constants regenerated from the Grain LFSR (`gen_poseidon.py`, equal to the reference `poseidonperm_x5_255_3.sage`).
//! Promoted from the spike (`research/anonymity/src/poseidon.rs`). UNAUDITED.

use crate::poseidon_consts::{MDS, RC};
use ark_bls12_381::Fr;
use ark_ff::{BigInteger, Field, PrimeField};
use std::sync::OnceLock;

pub const T: usize = 3;
pub const R_F: usize = 8;
pub const R_P: usize = 57;

/// Domain tags of `hash2`, carried in the capacity word (ZAP-0027).
pub mod tag {
    pub const OWNER: u64 = 1;
    pub const PAIR: u64 = 2;
    pub const LEAF: u64 = 3;
    pub const NF: u64 = 4;
    pub const NODE: u64 = 5;
    pub const PASSED: u64 = 6;
    pub const RHO: u64 = 7;
    pub const ASSOC: u64 = 8;
    pub const WMEMO: u64 = 9;
    pub const AK: u64 = 10;
    pub const IVK: u64 = 11;
}

pub(crate) struct Params {
    pub(crate) rc: Vec<Fr>,
    pub(crate) mds: [[Fr; T]; T],
}

pub(crate) fn params() -> &'static Params {
    static P: OnceLock<Params> = OnceLock::new();
    P.get_or_init(|| {
        let fr = |h: &str| -> Fr {
            let b: [u8; 32] = hex::decode(h)
                .expect("constant hex")
                .try_into()
                .expect("32 bytes");
            fr_from_be32(&b).expect("constant < r")
        };
        Params {
            rc: RC.iter().map(|h| fr(h)).collect(),
            mds: MDS.map(|row| row.map(fr)),
        }
    })
}

/// A 32-byte big-endian word as `Fr`, refused (`None`) unless `< r`: the one decoding entry of an input word.
pub fn fr_from_be32(b: &[u8; 32]) -> Option<Fr> {
    let f = Fr::from_be_bytes_mod_order(b);
    // the word may be a key: its copy on the heap is wiped
    let back = zeroize::Zeroizing::new(f.into_bigint().to_bytes_be());
    (back.as_slice() == b).then_some(f)
}

/// `sha256(RC[0..195] ‖ MDS row-major)`, each word 32 bytes big-endian: the digest `poseidon-reference.json` records
/// for the reference constants (ZAP-0027; `gen_poseidon.py`'s `digest`).
pub fn constants_digest() -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let p = params();
    let mut h = Sha256::new();
    for x in p.rc.iter().chain(p.mds.iter().flatten()) {
        h.update(x.into_bigint().to_bytes_be());
    }
    h.finalize().into()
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
        s = core::array::from_fn(|i| (0..T).map(|j| p.mds[i][j] * s[j]).sum());
    }
    s
}

/// Two-to-one compression with a domain tag: `perm([tag, x, y])[1]`.
pub fn hash2(tag: u64, x: Fr, y: Fr) -> Fr {
    perm([Fr::from(tag), x, y])[1]
}
