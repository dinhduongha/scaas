// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
use pool_spike::hash::{compress, permute, root_of, sponge, Tree, D8};
use pqzh_ligero::fq::{Fq, Q};

/// the vector file is the one this build generates (the forge test reads the same rows)
#[test]
fn kat_file_matches() {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(pool_spike::kat::path());
    let have = std::fs::read_to_string(p).expect("vector file");
    assert_eq!(have, pool_spike::kat::json());
}

/// x^3 is a permutation of F_q: 3 does not divide q - 1
#[test]
fn x3_is_a_permutation() {
    assert_ne!((Q - 1) % 3, 0);
}

/// the permutation is a bijection on a sample (distinct inputs, distinct outputs) and not the identity / linear
#[test]
fn permutation_sanity() {
    let mut a = [Fq::ZERO; 16];
    let mut b = [Fq::ZERO; 16];
    b[3] = Fq::ONE;
    permute(&mut a);
    permute(&mut b);
    assert_ne!(a, b);
    let mut c = [Fq::ZERO; 16];
    c[3] = Fq(2);
    permute(&mut c);
    // not affine: P(2 e3) - P(0) != 2 (P(e3) - P(0))
    assert_ne!(c[0] - a[0], (b[0] - a[0]) + (b[0] - a[0]));
}

/// the incremental root equals the root of every inserted leaf's path; sponge length is bound
#[test]
fn tree_paths_and_sponge_domains() {
    let mut t = Tree::new();
    for k in 0..6u64 {
        let leaf: D8 = std::array::from_fn(|i| Fq(k * 8 + i as u64 + 1));
        t.insert(leaf);
    }
    for (i, l) in t.leaves.iter().enumerate() {
        assert_eq!(root_of(l, i, &t.path(i)), t.root, "leaf {i}");
    }
    // a wrong sibling or index changes the root
    let mut p = t.path(4);
    p[0][0] += Fq::ONE;
    assert_ne!(root_of(&t.leaves[4], 4, &p), t.root);
    assert_ne!(root_of(&t.leaves[4], 5, &t.path(4)), t.root);
    // tags and lengths separate domains
    let m = [Fq(7); 8];
    assert_ne!(sponge(1, &m), sponge(2, &m));
    assert_ne!(sponge(1, &m), sponge(1, &[Fq(7); 9][..]));
    assert_ne!(compress(&[Fq(7); 8], &[Fq::ZERO; 8]), sponge(1, &m));
}
