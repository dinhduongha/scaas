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

/// Byte-level tree entries for a caller without arkworks 0.5 (the `ua-rs` pool facade's public tree calls, ZAP-0076; the
/// L3 plan's controller call 5: an API only, no circuit, transcript or relation moves). Every word is 32 bytes
/// big-endian and refused unless `< r`. A run of leaves is resumable: it starts from a frontier and a leaf count (the
/// contract's `frontier[32]` and `nextIndex`; an empty tree is count 0) and returns them, so successive runs over the
/// pages give the one run's root. A path is followed from a count at or below its index: the left siblings are the
/// frontier's when the leaf is inserted, the right ones the nodes built after it (an empty subtree's where none).
pub mod words {
    use super::{zeros, DEPTH};
    use crate::note::assoc_leaf;
    use crate::poseidon::{fr_from_be32, hash2, tag};
    use ark_bls12_381::Fr;
    use ark_ff::{BigInteger, PrimeField, Zero};

    pub type Word = [u8; 32];
    /// A leaf's index and its siblings from the leaf up.
    pub type Path = (u32, [Word; DEPTH]);

    /// Why a word-level call refused its input.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refused {
        /// A word `>= r`.
        NotAField,
        /// A leaf past `2^32 - 1`, or a run resumed at a full tree.
        TreeFull,
        /// A path followed from a run past its leaf or a sibling subtree it was not given.
        Index,
        /// A followed path that does not fold to the run's root: its leaf or a sibling carried is not the tree's.
        Path,
        /// An ASP list naming one position twice.
        DuplicatePosition,
    }

    fn word(f: &Fr) -> Word {
        let mut w = [0u8; 32];
        // the word may be a key (`hash2_word`, `reduce_wide`): its copy on the heap is wiped
        w.copy_from_slice(&zeroize::Zeroizing::new(f.into_bigint().to_bytes_be()));
        w
    }

    fn field(w: &Word) -> Result<Fr, Refused> {
        fr_from_be32(w).ok_or(Refused::NotAField)
    }

    /// A run of appended leaves over a resumed frontier, and optionally the path of one index.
    pub struct Run {
        next: u64,
        frontier: [Fr; DEPTH],
        zeros: [Fr; DEPTH + 1],
        root: Fr,
        follow: Option<Follow>,
    }

    /// The followed index, its leaf once known and the siblings found so far.
    struct Follow {
        index: u32,
        leaf: Option<Fr>,
        sib: [Option<Fr>; DEPTH],
    }

    impl Run {
        /// A run from `next` leaves and the contract's frontier (its words at levels the count does not use are read
        /// and checked, not used).
        pub fn resume(next: u64, frontier: &[Word; DEPTH]) -> Result<Run, Refused> {
            if next >> DEPTH != 0 {
                return Err(Refused::TreeFull);
            }
            let mut f = [Fr::zero(); DEPTH];
            for (d, w) in f.iter_mut().zip(frontier) {
                *d = field(w)?;
            }
            let z = zeros();
            // the root over `next` leaves: the empty leaf climbed from the next index over the frontier
            let mut root = Fr::zero();
            for i in 0..DEPTH {
                root = if (next >> i) & 1 == 0 {
                    hash2(tag::NODE, root, z[i])
                } else {
                    hash2(tag::NODE, f[i], root)
                };
            }
            Ok(Run {
                next,
                frontier: f,
                zeros: z,
                root,
                follow: None,
            })
        }

        /// Follow `index`'s path through the leaves this run appends, from the siblings an earlier run found (`None`
        /// where it found none; all `None` for a first run). An index the run starts at or below needs none: its left
        /// siblings are the frontier's when it is inserted. For an index below the run's count, every sibling subtree
        /// that holds a leaf below that count is behind the run: its node must be among `found`, and its leaf `leaf`,
        /// else `Index`. Neither enters the run's root: [`Run::path`] checks them against it.
        pub fn follow(
            &mut self,
            index: u32,
            leaf: Option<&Word>,
            found: &[Option<Word>; DEPTH],
        ) -> Result<(), Refused> {
            let leaf = leaf.map(field).transpose()?;
            if leaf.is_none() && u64::from(index) < self.next {
                return Err(Refused::Index);
            }
            let mut sib = [None; DEPTH];
            for (h, (d, w)) in sib.iter_mut().zip(found).enumerate() {
                if let Some(w) = w {
                    *d = Some(field(w)?);
                } else if u64::from(index) < self.next
                    && ((u64::from(index) >> h) ^ 1) << h < self.next
                {
                    return Err(Refused::Index);
                }
            }
            self.follow = Some(Follow { index, leaf, sib });
            Ok(())
        }

        /// The followed index, its leaf and the siblings found so far, for the next run.
        #[allow(clippy::type_complexity)]
        pub fn followed(&self) -> Option<(u32, Option<Word>, [Option<Word>; DEPTH])> {
            self.follow.as_ref().map(|f| {
                (
                    f.index,
                    f.leaf.map(|l| word(&l)),
                    f.sib.map(|s| s.map(|s| word(&s))),
                )
            })
        }

        /// Append one leaf word.
        pub fn push(&mut self, leaf: &Word) -> Result<(), Refused> {
            self.insert(field(leaf)?)
        }

        /// Append one association leaf from a `poolDeposits` position: `hash2(ASSOC, label, 0)`, or 0 where the record
        /// says `excluded` (ZAP-0012). The label is checked `< r` either way.
        pub fn push_label(&mut self, label: &Word, excluded: bool) -> Result<(), Refused> {
            let l = field(label)?;
            self.insert(if excluded { Fr::zero() } else { assoc_leaf(l) })
        }

        fn insert(&mut self, leaf: Fr) -> Result<(), Refused> {
            let j = self.next;
            if j >> DEPTH != 0 {
                return Err(Refused::TreeFull);
            }
            let mut cur = leaf;
            if let Some(f) = self.follow.as_mut().filter(|f| u64::from(f.index) == j) {
                f.leaf = Some(leaf);
            }
            for i in 0..DEPTH {
                if let Some(Follow { index, sib, .. }) = &mut self.follow {
                    let t = u64::from(*index);
                    if j >> i == (t >> i) ^ 1 {
                        sib[i] = Some(cur);
                    } else if j == t && (t >> i) & 1 == 1 {
                        sib[i] = Some(self.frontier[i]);
                    }
                }
                cur = if (j >> i) & 1 == 0 {
                    self.frontier[i] = cur;
                    hash2(tag::NODE, cur, self.zeros[i])
                } else {
                    hash2(tag::NODE, self.frontier[i], cur)
                };
            }
            self.next = j + 1;
            self.root = cur;
            Ok(())
        }

        /// The leaf count and the frontier, for the next run.
        pub fn state(&self) -> (u64, [Word; DEPTH]) {
            (self.next, self.frontier.map(|f| word(&f)))
        }

        /// The root over the leaves so far.
        pub fn root(&self) -> Word {
            word(&self.root)
        }

        /// The followed index's siblings from the leaf up, once the run holds it (`None` before); `Path` when they do not
        /// fold its leaf to the run's root.
        pub fn path(&self) -> Result<Option<Path>, Refused> {
            let Some(f) = self.follow.as_ref() else {
                return Ok(None);
            };
            if u64::from(f.index) >= self.next {
                return Ok(None);
            }
            let mut cur = f.leaf.ok_or(Refused::Index)?;
            let mut out = [[0u8; 32]; DEPTH];
            for i in 0..DEPTH {
                let s = f.sib[i].unwrap_or(self.zeros[i]);
                out[i] = word(&s);
                cur = if (f.index >> i) & 1 == 1 {
                    hash2(tag::NODE, s, cur)
                } else {
                    hash2(tag::NODE, cur, s)
                };
            }
            if cur != self.root {
                return Err(Refused::Path);
            }
            Ok(Some((f.index, out)))
        }
    }

    /// A label's association leaf `hash2(ASSOC, label, 0)` (ZAP-0012).
    pub fn association_leaf(label: &Word) -> Result<Word, Refused> {
        Ok(word(&assoc_leaf(field(label)?)))
    }

    /// `hash2(tag, x, y)` over words (ZAP-0027; the `ua-rs` key chain of ZAP-0028, L3 Task 8).
    pub fn hash2_word(t: u64, x: &Word, y: &Word) -> Result<Word, Refused> {
        Ok(word(&hash2(t, field(x)?, field(y)?)))
    }

    /// `OS2IP(b) mod r` of big-endian bytes (ZAP-0053's `F_s` over its 64-byte expansion, L3 Task 8).
    pub fn reduce_wide(b: &[u8]) -> Word {
        word(&Fr::from_be_bytes_mod_order(b))
    }

    /// `empty_nodes()[h]`: the root of an empty subtree of height `h` (`zeros()`, as words).
    pub fn empty_nodes() -> [Word; DEPTH] {
        let z = zeros();
        core::array::from_fn(|h| word(&z[h]))
    }

    /// The root a path folds to: `leaf` at `index` with its siblings from the leaf up.
    pub fn path_root(leaf: &Word, index: u32, siblings: &[Word; DEPTH]) -> Result<Word, Refused> {
        let mut cur = field(leaf)?;
        for (i, s) in siblings.iter().enumerate() {
            let s = field(s)?;
            cur = if (index >> i) & 1 == 1 {
                hash2(tag::NODE, s, cur)
            } else {
                hash2(tag::NODE, cur, s)
            };
        }
        Ok(word(&cur))
    }

    /// An ASP list's tree (ZAP-0026): each entry `(position, label)` puts `hash2(ASSOC, label, 0)` at the position the
    /// ASP chose, every other position empty. Its root, and for the first entry (in list order) naming `label` its
    /// position and 32 siblings. A position named twice refuses the list.
    pub fn asp_tree(
        entries: &[(u32, Word)],
        label: Option<&Word>,
    ) -> Result<(Word, Option<Path>), Refused> {
        let mut level: Vec<(u64, Fr)> = Vec::with_capacity(entries.len());
        let mut target = None;
        for (pos, l) in entries {
            let f = field(l)?;
            if target.is_none() && label == Some(l) {
                target = Some(*pos);
            }
            level.push((u64::from(*pos), assoc_leaf(f)));
        }
        level.sort_unstable_by_key(|e| e.0);
        if level.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(Refused::DuplicatePosition);
        }
        let z = zeros();
        let mut sib = [[0u8; 32]; DEPTH];
        for (h, s) in sib.iter_mut().enumerate() {
            if let Some(t) = target {
                let want = (u64::from(t) >> h) ^ 1;
                let node = level
                    .binary_search_by_key(&want, |e| e.0)
                    .map_or(z[h], |k| level[k].1);
                *s = word(&node);
            }
            let mut up: Vec<(u64, Fr)> = Vec::with_capacity(level.len().div_ceil(2));
            let mut k = 0;
            while k < level.len() {
                let (idx, v) = level[k];
                let (l, r, step) = if idx & 1 == 0 {
                    match level.get(k + 1) {
                        Some(&(i2, v2)) if i2 == idx + 1 => (v, v2, 2),
                        _ => (v, z[h], 1),
                    }
                } else {
                    (z[h], v, 1)
                };
                up.push((idx >> 1, hash2(tag::NODE, l, r)));
                k += step;
            }
            level = up;
        }
        let root = level.first().map_or(z[DEPTH], |e| e.1);
        Ok((word(&root), target.map(|t| (t, sib))))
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
