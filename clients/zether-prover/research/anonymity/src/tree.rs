// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's append-only Merkle tree (PQZ note §4.2): depth 32, empty leaf 0, `node = hash2(NODE, left, right)`.
//! A native model for the prover (every leaf kept); the contract keeps the frontier and the last 30 roots.

use crate::poseidon::{hash2, TAG_NODE};
use ark_bls12_381::Fr;
use ark_ff::Zero;

pub const DEPTH: usize = 32;

/// `zeros()[i]` is the root of an empty subtree of height `i` (`zeros()[0]` = the empty leaf).
pub fn zeros() -> [Fr; DEPTH + 1] {
    let mut z = [Fr::zero(); DEPTH + 1];
    for i in 0..DEPTH {
        z[i + 1] = hash2(TAG_NODE, z[i], z[i]);
    }
    z
}

pub struct Tree {
    leaves: Vec<Fr>,
    zeros: [Fr; DEPTH + 1],
}

impl Default for Tree {
    fn default() -> Self {
        Self::new()
    }
}

impl Tree {
    pub fn new() -> Tree {
        Tree {
            leaves: Vec::new(),
            zeros: zeros(),
        }
    }

    pub fn insert(&mut self, leaf: Fr) -> u32 {
        self.leaves.push(leaf);
        (self.leaves.len() - 1) as u32
    }

    /// The nodes of level `h` that are not empty (level 0 = the leaves).
    fn level(&self, h: usize) -> Vec<Fr> {
        let mut cur = self.leaves.clone();
        for z in &self.zeros[..h] {
            cur = cur
                .chunks(2)
                .map(|p| hash2(TAG_NODE, p[0], *p.get(1).unwrap_or(z)))
                .collect();
        }
        cur
    }

    pub fn root(&self) -> Fr {
        self.level(DEPTH)
            .first()
            .copied()
            .unwrap_or(self.zeros[DEPTH])
    }

    /// The siblings from the leaf up and the index bits (`true`: the node is a right child).
    pub fn path(&self, index: u32) -> ([Fr; DEPTH], [bool; DEPTH]) {
        let mut sib = [Fr::zero(); DEPTH];
        let mut bits = [false; DEPTH];
        for h in 0..DEPTH {
            let lv = self.level(h);
            let i = (index >> h) as usize;
            bits[h] = i & 1 == 1;
            sib[h] = *lv.get(i ^ 1).unwrap_or(&self.zeros[h]);
        }
        (sib, bits)
    }
}
