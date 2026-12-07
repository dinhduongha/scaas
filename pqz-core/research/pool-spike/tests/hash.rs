// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
use pool_spike::hash::{compress, permute, root_of, sponge, Tree, D8, NO_DOM};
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
    assert_ne!(sponge(1, &NO_DOM, &m), sponge(2, &NO_DOM, &m));
    assert_ne!(sponge(1, &NO_DOM, &m), sponge(1, &NO_DOM, &[Fq(7); 9][..]));
    assert_ne!(
        compress(&[Fq(7); 8], &[Fq::ZERO; 8]),
        sponge(1, &NO_DOM, &m)
    );
}

/// F-6: the capacity carries the generator's IV, so a one-block sponge is not the compression of the message with
/// the plain capacity (tag, length, 0^6) as the right child (the relation C(m, cap) - m = H(m) holds only for the
/// full capacity, a fixed pseudo-random right child)
#[test]
fn a_sponge_is_not_the_plain_compression() {
    let m: D8 = std::array::from_fn(|i| Fq(i as u64 + 11));
    for tag in 1..=4u64 {
        let mut right = [Fq::ZERO; 8];
        right[0] = Fq(tag);
        right[1] = Fq(8);
        let c = compress(&m, &right);
        let d: D8 = std::array::from_fn(|i| c[i] - m[i]);
        assert_ne!(d, sponge(tag, &NO_DOM, &m), "tag {tag}");
    }
}

/// F-1, E-4: one (nk, rho) gives another nullifier at another leaf index and in another pool
#[test]
fn nullifier_binds_index_and_pool() {
    use pool_spike::rel::fixture;
    let n = fixture::note(1, 5);
    let (p1, p2) = (fixture::pool_dom(), fixture::other_pool_dom());
    assert_ne!(n.nf(&p1, 4), n.nf(&p1, 5), "two leaves, one nullifier");
    assert_ne!(n.nf(&p1, 5), n.nf(&p2, 5), "two pools, one nullifier");
}

/// E-3, the option `Creator` (owner 2026-11-30): a ragequit publishes the nullifier a withdraw of the note would, so
/// the nullifier comes from the note secret rho that its creator holds (and delivers to the owner), the leaf index and
/// the pool's constant, not from the owner's nk: two notes with one rho and different owners have one nullifier at one
/// index
#[test]
fn nullifier_is_the_creators_to_compute() {
    use pool_spike::rel::fixture;
    let (a, mut b) = (fixture::note(1, 5), fixture::note(1, 5));
    b.nk = fixture::d8("another-owner", 0);
    let p = fixture::pool_dom();
    assert_eq!(
        a.nf_creator(&p, 7),
        b.nf_creator(&p, 7),
        "the nullifier depends on the owner's nk"
    );
    // the default `Lineage` nullifier is the owner's: it needs nk
    assert_ne!(a.nf(&p, 7), b.nf(&p, 7));
}

/// hash review F-9: the frontier insert refuses index 2^32 (PQP-0007 `TreeFull()`); 2^32 - 1, the last leaf, is accepted
#[test]
fn tree_full_at_depth_32() {
    use pool_spike::hash::{insert_frontier, zeros, TreeFull, DEPTH};
    let z = zeros();
    let mut filled = z[..DEPTH].to_vec();
    let leaf: D8 = std::array::from_fn(|i| Fq(i as u64 + 1));
    assert!(insert_frontier(&mut filled, &z, (1 << DEPTH) - 1, &leaf).is_ok());
    assert_eq!(
        insert_frontier(&mut filled, &z, 1 << DEPTH, &leaf),
        Err(TreeFull),
        "index 2^32 accepted"
    );
}

/// hash review F-5, stated: a one-block sponge is the compression with the full capacity as its right input, less the
/// message; a tagged compression is the compression with its second input shifted by the capacity (length word 16), so
/// neither is a separate function: the uses are kept apart by their positions and tags (hash note §3.2)
#[test]
fn sponge_and_tagged_compression_identities() {
    use pool_spike::hash::{capacity, tcompress, TAG_NF_LINEAGE, TAG_PRE};
    let (x, y): (D8, D8) = (
        std::array::from_fn(|i| Fq(i as u64 + 3)),
        std::array::from_fn(|i| Fq(i as u64 + 40)),
    );
    let c = compress(&x, &capacity(5, 8, &NO_DOM));
    let d: D8 = std::array::from_fn(|i| c[i] - x[i]);
    assert_eq!(d, sponge(5, &NO_DOM, &x));
    let k = capacity(TAG_PRE, 16, &NO_DOM);
    let shifted: D8 = std::array::from_fn(|i| y[i] + k[i]);
    assert_eq!(tcompress(TAG_PRE, &NO_DOM, &x, &y), compress(&x, &shifted));
    // the tag separates two uses of one input; the plain tree node is a third value
    assert_ne!(
        tcompress(TAG_PRE, &NO_DOM, &x, &y),
        tcompress(TAG_NF_LINEAGE, &NO_DOM, &x, &y)
    );
    assert_ne!(tcompress(TAG_PRE, &NO_DOM, &x, &y), compress(&x, &y));
}

/// hash review F-7: the committed vectors hold a row for every tag the pool spec uses, in its mode and length: the
/// sponge tags 1 (the 19-word leaf), 2 (the 8-word CREATOR nullifier), 3, 4, 5, 6, 8, and the tagged compressions 7, 9,
/// 10, 11, 12 (the auditor link's commitment, Fable re-review R-4 / the owner's Q6 answer)
#[test]
fn vectors_cover_every_tag_in_use() {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(pool_spike::kat::path());
    let have = std::fs::read_to_string(p).expect("vector file");
    for (tag, len) in [(1, 19), (2, 8), (3, 8), (4, 10), (5, 8), (6, 1), (8, 8)] {
        let row = format!("\"tag\": {tag}, \"len\": {len},");
        assert!(have.contains(&row), "no sponge row {row}");
    }
    let tc = have
        .split("\"tcompress\"")
        .nth(1)
        .expect("no tagged compression rows");
    for tag in [7, 9, 10, 11, 12] {
        assert!(
            tc.contains(&format!("\"tag\": {tag},")),
            "no tagged compression row for tag {tag}"
        );
    }
}

/// Fable re-review R-1 (P0): the payer of a LINEAGE deposit chooses rho. Were the capacity shift added to rho's block
/// (`C_10(nk, rho)`), rho = kappa_3 - kappa_10 makes the nullifier `P(nk || kappa_3)[..8] + nk = a + nk`, and the payer,
/// who holds `a`, reads `nk = nf - a` from the payee's spend
#[test]
fn lineage_nullifier_hides_nk_from_a_chosen_rho() {
    use pool_spike::hash::{
        capacity, expand, nf_dom, nf_lineage, pool_dom, tcompress, TAG_ADDR, TAG_NF_LINEAGE,
    };
    let pool = pool_dom(&[0x76; 32], &[0x22; 20]);
    let nk: D8 = expand(b"r1-nk", 8).try_into().unwrap();
    let a = sponge(TAG_ADDR, &NO_DOM, &nk);
    let (k3, k10) = (
        capacity(TAG_ADDR, 8, &NO_DOM),
        capacity(TAG_NF_LINEAGE, 16, &nf_dom(&pool, 5)),
    );
    let rho: D8 = std::array::from_fn(|i| k3[i] - k10[i]);
    let minus_a = |nf: D8| -> D8 { std::array::from_fn(|i| nf[i] - a[i]) };
    // positive control: the attack works on the order with the shift on rho's block
    let shifted_on_rho = tcompress(TAG_NF_LINEAGE, &nf_dom(&pool, 5), &nk, &rho);
    assert_eq!(minus_a(shifted_on_rho), nk, "control: the attack's rho");
    assert_ne!(
        minus_a(nf_lineage(&pool, 5, &nk, &rho)),
        nk,
        "nk recovered from nf - a"
    );
}

/// Fable re-review R-2: with the index in the shifted block, a rho shifted by the index difference gave two notes of
/// one nk one nullifier at two leaves. A nullifier is unique per (nk, leaf index, pool): no shift of rho in any word
/// cancels the index
#[test]
fn lineage_nullifier_unique_per_note() {
    use pool_spike::hash::{expand, nf_dom, nf_lineage, pool_dom, tcompress, TAG_NF_LINEAGE};
    let (pool, other) = (
        pool_dom(&[0x76; 32], &[0x22; 20]),
        pool_dom(&[0x76; 32], &[0x23; 20]),
    );
    let nk: D8 = expand(b"r2-nk", 8).try_into().unwrap();
    let rho: D8 = expand(b"r2-rho", 8).try_into().unwrap();
    let shift = |w: usize| -> D8 {
        let mut r = rho;
        r[w] += Fq(5) - Fq(6);
        r
    };
    // positive control: the index shift cancels when it lands on rho's block (word 2 = domain word 0)
    assert_eq!(
        tcompress(TAG_NF_LINEAGE, &nf_dom(&pool, 5), &nk, &rho),
        tcompress(TAG_NF_LINEAGE, &nf_dom(&pool, 6), &nk, &shift(2)),
        "control: the shifted rho"
    );
    let nf = nf_lineage(&pool, 5, &nk, &rho);
    for w in 0..8 {
        assert_ne!(
            nf,
            nf_lineage(&pool, 6, &nk, &shift(w)),
            "two notes share one nullifier (rho shifted in word {w})"
        );
    }
    assert_ne!(
        nf,
        nf_lineage(&pool, 6, &nk, &rho),
        "two leaves, one nullifier"
    );
    assert_ne!(
        nf,
        nf_lineage(&other, 5, &nk, &rho),
        "two pools, one nullifier"
    );
}
