// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0028, ZAP-0033, ZAP-0064, ZAP-0007: the note, its leaf and owner, the nullifiers with `poolId`, `ρ′`, `wMemo`, the trees.

use ark_bls12_381::Fr;
use ark_ff::Zero;
use zether_pool::note::{
    ak, assoc_leaf, ivk, leaf, nf_creator, nf_lineage, owner, pair_right, rho_next, wmemo,
    wmemo_recover,
};
use zether_pool::poseidon::{hash2, tag};
use zether_pool::tree::{zeros, Tree, DEPTH};

fn f(x: u64) -> Fr {
    Fr::from(x)
}

/// F-2: one opening inserted at two indices makes two equal leaves with two nullifiers, under either mode.
#[test]
fn two_leaves_two_nullifiers() {
    let (nk, rho, label, pool) = (f(11), f(12), f(13), f(14));
    let p = pair_right(false, owner(nk, Fr::zero()), rho);
    let mut t = Tree::new();
    let i0 = t.insert(leaf(100, label, p)).unwrap();
    let i1 = t.insert(leaf(100, label, p)).unwrap();
    assert_eq!((i0, i1), (0, 1));
    assert_ne!(nf_lineage(nk, i0, pool), nf_lineage(nk, i1, pool));
    assert_ne!(nf_creator(rho, i0, pool), nf_creator(rho, i1, pool));
}

/// One `(nk, index)` in two pools never shares a nullifier: `index + 2^32·poolId`.
#[test]
fn pool_id_separates() {
    let (nk, rho) = (f(21), f(22));
    assert_ne!(nf_lineage(nk, 5, f(1)), nf_lineage(nk, 5, f(2)));
    assert_ne!(nf_creator(rho, 5, f(1)), nf_creator(rho, 5, f(2)));
    // the packing itself: index 5 in pool 1 is the word 5 + 2^32
    assert_eq!(
        nf_lineage(nk, 5, f(1)),
        hash2(tag::NF, nk, f(5 + (1u64 << 32)))
    );
    assert_eq!(
        nf_creator(rho, 7, f(3)),
        hash2(tag::NF, rho, f(7 + (3u64 << 32)))
    );
}

/// Z-5: the leaf hash is ordered, so a right pair chosen equal to some note's left pair `hash2(PAIR, v′, label′)` is
/// only the right pair of a note whose owner is `v′`, and swapping the pairs gives another leaf.
#[test]
fn right_pair_position() {
    let (v1, label1) = (77u64, f(31));
    let left1 = hash2(tag::PAIR, f(v1), label1);
    assert_eq!(pair_right(false, f(v1), label1), left1); // the owner word of such a right pair is v′
    let right1 = pair_right(false, owner(f(32), Fr::zero()), f(33));
    let cm = leaf(v1, label1, right1);
    assert_eq!(cm, hash2(tag::LEAF, left1, right1));
    assert_ne!(cm, hash2(tag::LEAF, right1, left1));
    // PASSED and PAIR differ for one (a, ρ) (ZAP-0033)
    assert_ne!(pair_right(true, f(1), f(2)), pair_right(false, f(1), f(2)));
    assert_eq!(pair_right(true, f(1), f(2)), hash2(tag::PASSED, f(1), f(2)));
    assert_eq!(rho_next(f(9)), hash2(tag::RHO, f(9), Fr::zero()));
    assert_eq!(assoc_leaf(f(9)), hash2(tag::ASSOC, f(9), Fr::zero()));
    assert_eq!(owner(f(9), f(4)), hash2(tag::OWNER, f(9), f(4)));
}

/// ZAP-0028: one key set `(ask, nk)` and two diversifiers give two addresses, each
/// `hash2(OWNER, hash2(IVK, hash2(AK, ask, 0), nk), d)` (computed here from `hash2` alone); one `d` twice gives one
/// address (the control).
#[test]
fn key_chain_two_addresses() {
    let (ask, nk, d1, d2) = (f(61), f(62), f(63), f(64));
    let expect = |d: Fr| {
        hash2(
            tag::OWNER,
            hash2(tag::IVK, hash2(tag::AK, ask, Fr::zero()), nk),
            d,
        )
    };
    let a = |d: Fr| owner(ivk(ak(ask), nk), d);
    assert_eq!(a(d1), expect(d1));
    assert_eq!(a(d2), expect(d2));
    assert_ne!(a(d1), a(d2));
    assert_eq!(a(d1), a(d1));
}

#[test]
fn wmemo_roundtrip() {
    let (nsec, cl) = (f(41), f(42));
    for w in [0u64, 1, 123_456, u64::MAX] {
        assert_eq!(wmemo_recover(wmemo(w, nsec, cl), nsec, cl), Some(w));
    }
    // another key opens nothing in range (overwhelmingly)
    assert_eq!(wmemo_recover(wmemo(5, nsec, cl), f(43), cl), None);
}

/// R-1: the mask is keyed to the attempt (`changeLeaf`). Two attempts with equal `change` (only `w` and `fee` trade
/// off) differ by exactly the public fee difference; another `change` gives another mask, so `w₁ − w₂` stays hidden.
#[test]
fn wmemo_equal_change_differs_by_fee() {
    let nsec = f(51);
    let (v, fee1, fee2) = (1_000u64, 10u64, 25u64);
    let change = 400u64;
    let (w1, w2) = (v - change - fee1, v - change - fee2);
    let cl = leaf(
        change,
        f(52),
        pair_right(false, owner(nsec, Fr::zero()), f(53)),
    );
    assert_eq!(wmemo(w1, nsec, cl) - wmemo(w2, nsec, cl), f(fee2 - fee1));
    let cl2 = leaf(
        change - 1,
        f(52),
        pair_right(false, owner(nsec, Fr::zero()), f(53)),
    );
    let w3 = v - (change - 1) - fee1;
    assert_ne!(wmemo(w3, nsec, cl2) - wmemo(w1, nsec, cl), f(w3 - w1));
}

/// The tree holds 2^32 leaves: the last index is 2^32 − 1, the next insert is refused, never wrapped onto 0.
#[cfg(feature = "test-hooks")]
#[test]
fn tree_full_at_2_pow_32() {
    let mut t = Tree::at_index((1u64 << 32) - 1);
    assert_eq!(t.insert(f(1)), Ok(u32::MAX));
    assert!(t.insert(f(2)).is_err());
    assert!(t.insert(f(3)).is_err());
}

/// The frontier's incremental root equals every leaf's path folded to the top, across the subtree crossings of the
/// first 9 inserts; the empty tree's root is `zeros()[DEPTH]`.
#[test]
fn frontier_crossing_roots() {
    let mut t = Tree::new();
    assert_eq!(t.root(), zeros()[DEPTH]);
    for k in 0..9u64 {
        t.insert(f(1000 + k)).unwrap();
        for j in 0..=k as u32 {
            let (sib, bits) = t.path(j).unwrap();
            let mut cur = f(1000 + j as u64);
            for h in 0..DEPTH {
                cur = if bits[h] {
                    hash2(tag::NODE, sib[h], cur)
                } else {
                    hash2(tag::NODE, cur, sib[h])
                };
            }
            assert_eq!(cur, t.root(), "leaf {j} after {} inserts", k + 1);
        }
    }
    // after 9 leaves: level 0's left node is leaf 8, level 3's the root of leaves 0..8
    assert_eq!(t.frontier()[0], f(1008));
    let (sib, _) = t.path(8).unwrap();
    assert_eq!(t.frontier()[3], sib[3]);
}

/// Review Z-16 (Codex A-16, X-9, E-14; Fable A-7): a path exists only for a leaf the tree holds; an index past the last
/// leaf is refused (the old path built one from empty subtrees, a root no deposit made).
#[test]
fn path_bounded() {
    let mut t = Tree::new();
    for k in 0..3u64 {
        t.insert(f(2000 + k)).unwrap();
    }
    for j in [3u32, 4, u32::MAX] {
        assert!(
            format!("{:?}", t.path(j)).starts_with("None"),
            "a path for index {j} past the last leaf (3 leaves)"
        );
    }
    assert!(format!("{:?}", t.path(2)).starts_with("Some"));
}
