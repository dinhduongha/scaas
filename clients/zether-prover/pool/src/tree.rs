// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's append-only Merkle trees (ZAP-0007, ZAP-0012): depth 32, empty leaf 0, `node = hash2(NODE, left, right)`.
//! The frontier and the incremental root are the contract's (`_insert`); the leaves kept here give the prover its
//! paths. Promoted from the spike (`research/anonymity/src/tree.rs`). UNAUDITED.

use crate::poseidon::{hash2, tag};
use ark_bls12_381::Fr;
use ark_ff::Zero;

pub const DEPTH: usize = 32;

/// The tree holds `2^32` leaves; one more insert is refused, never wrapped onto index 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeFull;

/// `zeros()[i]` is the root of an empty subtree of height `i` (`zeros()[0]` = the empty leaf).
pub fn zeros() -> [Fr; DEPTH + 1] {
    let mut z = [Fr::zero(); DEPTH + 1];
    for i in 0..DEPTH {
        z[i + 1] = hash2(tag::NODE, z[i], z[i]);
    }
    z
}

pub struct Tree {
    leaves: Vec<Fr>,
    zeros: [Fr; DEPTH + 1],
    frontier: [Fr; DEPTH],
    next: u64,
    root: Fr,
}

impl Default for Tree {
    fn default() -> Self {
        Self::new()
    }
}

impl Tree {
    pub fn new() -> Tree {
        let zeros = zeros();
        Tree {
            leaves: Vec::new(),
            zeros,
            frontier: [Fr::zero(); DEPTH],
            next: 0,
            root: zeros[DEPTH],
        }
    }

    /// Test only: an empty tree whose next index is `next` (its earlier leaves unknown), for the full check.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn at_index(next: u64) -> Tree {
        Tree {
            next,
            ..Tree::new()
        }
    }

    /// Append `leaf` at the next index, as the contract's `_insert`: per level, a left node fills the frontier slot
    /// and meets the empty subtree, a right node meets the frontier slot.
    pub fn insert(&mut self, leaf: Fr) -> Result<u32, TreeFull> {
        let idx = self.next;
        if idx >> DEPTH != 0 {
            return Err(TreeFull);
        }
        let mut cur = leaf;
        for i in 0..DEPTH {
            cur = if (idx >> i) & 1 == 0 {
                self.frontier[i] = cur;
                hash2(tag::NODE, cur, self.zeros[i])
            } else {
                hash2(tag::NODE, self.frontier[i], cur)
            };
        }
        self.leaves.push(leaf);
        self.next = idx + 1;
        self.root = cur;
        Ok(idx as u32)
    }

    pub fn root(&self) -> Fr {
        self.root
    }

    /// The contract's frontier: per level, the last left node.
    pub fn frontier(&self) -> &[Fr; DEPTH] {
        &self.frontier
    }

    /// The siblings from the leaf up and the index bits (`true`: the node is a right child) of a leaf the tree holds;
    /// `None` for an index past the last leaf (review Z-16). One pass: each level is hashed once from the one below.
    pub fn path(&self, index: u32) -> Option<([Fr; DEPTH], [bool; DEPTH])> {
        if u64::from(index) >= self.next || index as usize >= self.leaves.len() {
            return None;
        }
        let mut sib = [Fr::zero(); DEPTH];
        let mut bits = [false; DEPTH];
        let mut lv = self.leaves.clone();
        for h in 0..DEPTH {
            let i = (index >> h) as usize;
            bits[h] = i & 1 == 1;
            sib[h] = *lv.get(i ^ 1).unwrap_or(&self.zeros[h]);
            lv = lv
                .chunks(2)
                .map(|p| hash2(tag::NODE, p[0], *p.get(1).unwrap_or(&self.zeros[h])))
                .collect();
        }
        Some((sib, bits))
    }
}

/// Review Z-31 (Fable A-10 (b)): the full-tree refusal in the default-feature run too.
#[cfg(test)]
mod full {
    use super::Tree;
    use ark_bls12_381::Fr;

    #[test]
    fn tree_full_at_2_pow_32() {
        let mut t = Tree::at_index((1u64 << 32) - 1);
        assert_eq!(t.insert(Fr::from(1u64)), Ok(u32::MAX));
        assert!(
            t.insert(Fr::from(2u64)).is_err(),
            "an insert past 2^32 - 1 accepted"
        );
    }
}
