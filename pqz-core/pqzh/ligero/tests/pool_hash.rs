// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool hash in pqzh (PQP-0010, PQP-0011, PQP-0007; pqz-pool L0 Task 2) against the generator's hash rows
//! (smartcontracts/vectors/pqz-pool/<set>/hash-<m>.json, PQP-0119 row 1). UNAUDITED.
mod common;

use common::{pool_vectors, J};
use pqzh_ligero::fq::Fq;
use pqzh_ligero::pool::{
    capacity, compress, nf_dom, nf_lineage, permute, pool_dom, root_of, sponge, tcompress, zeros,
    PoolMatrix, Tree, TreeFull, D8, HAS_POOL, TAG_ADDR, TAG_IVK, TAG_NF_LINEAGE, TAG_SPEND,
};

fn matrix(m: PoolMatrix) -> &'static str {
    match m {
        PoolMatrix::Mds => "hash-mds.json",
        PoolMatrix::P2 => "hash-p2.json",
    }
}

const _: () = assert!(HAS_POOL, "every set pqzh builds for has the pool hash");

fn rows_match(m: PoolMatrix) {
    let k = pool_vectors(matrix(m));
    for r in k.get("permute").arr() {
        let mut s: [Fq; 16] = r.get("input").fq();
        permute(m, &mut s);
        assert_eq!(s, r.get("output").fq::<16>(), "permute");
    }
    for r in k.get("compress").arr() {
        assert_eq!(
            compress(m, &r.get("left").fq(), &r.get("right").fq()),
            r.get("output").fq::<8>(),
            "compress"
        );
    }
    let p = k.get("pool");
    let hex = |j: &J| -> Vec<u8> {
        let s = &j.str()[2..];
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let (cu, tk) = (hex(p.get("chainUid")), hex(p.get("token")));
    assert_eq!(
        pool_dom(&cu.try_into().unwrap(), &tk.try_into().unwrap()),
        p.get("dom").fq::<6>(),
        "pool constant"
    );
    for r in k.get("sponge").arr() {
        let (tag, dom, msg) = (
            r.get("tag").u64(),
            r.get("dom").fq::<6>(),
            r.get("input").fqs(),
        );
        assert_eq!(
            capacity(m, tag, msg.len(), &dom),
            r.get("capacity").fq::<8>(),
            "sponge capacity, tag {tag}"
        );
        assert_eq!(
            sponge(m, tag, &dom, &msg),
            r.get("output").fq::<8>(),
            "sponge tag {tag}"
        );
    }
    for r in k.get("tcompress").arr() {
        let (tag, dom) = (r.get("tag").u64(), r.get("dom").fq::<6>());
        assert_eq!(
            capacity(m, tag, 16, &dom),
            r.get("capacity").fq::<8>(),
            "tcompress capacity, tag {tag}"
        );
        let out = tcompress(m, tag, &dom, &r.get("x").fq(), &r.get("y").fq());
        assert_eq!(out, r.get("output").fq::<8>(), "tcompress tag {tag}");
    }
    let tr = k.get("tree");
    let mut t = Tree::new(m);
    assert_eq!(t.root(), tr.get("roots").arr()[0].fq::<8>(), "empty root");
    for (i, (l, want)) in tr
        .get("leaves")
        .arr()
        .iter()
        .zip(&tr.get("roots").arr()[1..])
        .enumerate()
    {
        assert_eq!(t.insert(l.fq()), Ok(i as u32));
        assert_eq!(t.root(), want.fq::<8>(), "root after {} inserts", i + 1);
    }
    for i in 0..t.len() as u32 {
        assert_eq!(
            root_of(m, &t.leaf(i), i, &t.path(i)),
            t.root(),
            "path of leaf {i}"
        );
    }
}

#[test]
fn rows_match_mds() {
    rows_match(PoolMatrix::Mds);
}

#[test]
fn rows_match_p2() {
    rows_match(PoolMatrix::P2);
}

#[test]
fn variants_differ() {
    let mut a = [Fq(7); 16];
    let mut b = a;
    permute(PoolMatrix::Mds, &mut a);
    permute(PoolMatrix::P2, &mut b);
    assert_ne!(a, b);
}

#[test]
fn empty_root_is_z32() {
    for m in [PoolMatrix::Mds, PoolMatrix::P2] {
        let z = zeros(m);
        assert_eq!(z[0], [Fq::ZERO; 8]);
        for h in 0..32 {
            assert_eq!(z[h + 1], compress(m, &z[h], &z[h]));
        }
        assert_eq!(Tree::new(m).root(), z[32]);
        assert_eq!(
            z[32],
            pool_vectors(matrix(m))
                .get("tree")
                .get("emptyRoot")
                .fq::<8>()
        );
    }
}

#[test]
fn tree_full_at_2_pow_32() {
    for m in [PoolMatrix::Mds, PoolMatrix::P2] {
        let row = pool_vectors(matrix(m));
        let last = row.get("index").get("last");
        assert_eq!(last.get("idx").u64(), (1 << 32) - 1);
        let fr: Vec<D8> = last.get("frontier").arr().iter().map(|x| x.fq()).collect();
        let fr: [D8; 32] = fr.try_into().unwrap();
        let mut t = Tree::at(m, (1 << 32) - 1, fr).expect("the last index resumes");
        assert_eq!(t.len(), (1 << 32) - 1);
        assert_eq!(
            t.insert(last.get("leaf").fq()),
            Ok(u32::MAX),
            "the last index is accepted"
        );
        assert_eq!(t.root(), last.get("root").fq::<8>());
        let inv = row.get("index").get("firstInvalid");
        assert_eq!(
            (inv.get("idx").u64(), inv.get("error").str()),
            (1 << 32, "TreeFull")
        );
        let root = t.root();
        assert_eq!(t.insert([Fq::ONE; 8]), Err(TreeFull), "an insert at 2^32");
        assert_eq!(t.root(), root, "a refused insert changes nothing");
        // L0 review group 7 (Codex C-6, R-11, E-8; Fable R-6): the count is 2^32, and a full tree is never resumed
        // from the frontier alone (its root is not derivable from it: the empty root would come back)
        assert_eq!(t.len(), 1 << 32, "a full tree counts 2^32 leaves");
        assert!(
            Tree::at(m, 1 << 32, fr).is_err(),
            "a full tree from the frontier"
        );
        assert!(Tree::at(m, (1 << 32) + 1, fr).is_err(), "beyond capacity");
    }
}

/// Fable re-review R-1, restated by the overview's §15 (O4): `C_10(ρ, nk)` shifts the owner's `nk` by the capacity,
/// never the payer's `ρ`: it equals `C(ρ, nk + κ_10)` and differs from the old order `C(nk, ρ + κ_10)`
#[test]
fn nf_lineage_shift() {
    for m in [PoolMatrix::Mds, PoolMatrix::P2] {
        let ln = pool_vectors(matrix(m));
        let pool: [Fq; 6] = ln.get("pool").get("dom").fq();
        let ln = ln.get("lineage");
        let (nk, rho): (D8, D8) = (ln.get("nk").fq(), ln.get("rho").fq());
        let k10 = capacity(m, TAG_NF_LINEAGE, 16, &nf_dom(&pool, 5));
        let nf = nf_lineage(m, &pool, 5, &nk, &rho);
        let shifted: D8 = std::array::from_fn(|i| nk[i] + k10[i]);
        assert_eq!(
            nf,
            compress(m, &rho, &shifted),
            "C_10(rho, nk) = C(rho, nk + kappa)"
        );
        assert_eq!(nf, ln.get("nf").fq::<8>());
        let old = compress(m, &nk, &std::array::from_fn(|i| rho[i] + k10[i]));
        assert_eq!(old, ln.get("nfOldOrder").fq::<8>(), "the row's old order");
        assert_ne!(nf, old, "the shift on the payer's rho");
    }
}

/// PQP-0011's key chain (O4): `ak = H_13(ask)` a sponge, `o = C_14(ak, nk)` and `a_k = C_3(o, d_k)` tagged
/// compressions; the rows found by the constants exist in their mode's section and reproduce
#[test]
fn key_chain_tags_have_rows() {
    for m in [PoolMatrix::Mds, PoolMatrix::P2] {
        let k = pool_vectors(matrix(m));
        let sp: Vec<_> = k
            .get("sponge")
            .arr()
            .iter()
            .filter(|r| r.get("tag").u64() == TAG_SPEND)
            .collect();
        assert_eq!(sp.len(), 1, "one sponge row of TAG_SPEND");
        let r = &sp[0];
        assert_eq!(
            sponge(m, TAG_SPEND, &r.get("dom").fq(), &r.get("input").fqs()),
            r.get("output").fq::<8>(),
            "H_13"
        );
        for tag in [TAG_IVK, TAG_ADDR] {
            let tc: Vec<_> = k
                .get("tcompress")
                .arr()
                .iter()
                .filter(|r| r.get("tag").u64() == tag)
                .collect();
            assert_eq!(tc.len(), 1, "one tagged compression row of tag {tag}");
            let r = &tc[0];
            assert_eq!(
                tcompress(
                    m,
                    tag,
                    &r.get("dom").fq(),
                    &r.get("x").fq(),
                    &r.get("y").fq()
                ),
                r.get("output").fq::<8>(),
                "C_{tag}"
            );
        }
    }
}

/// Fable re-review R-2: rho shifted by the index difference at the next leaf gives another nullifier
#[test]
fn nf_index_shift() {
    for m in [PoolMatrix::Mds, PoolMatrix::P2] {
        let row = pool_vectors(matrix(m));
        let pool: [Fq; 6] = row.get("pool").get("dom").fq();
        let ln = row.get("lineage");
        let (nk, rho): (D8, D8) = (ln.get("nk").fq(), ln.get("rho").fq());
        let mut rho2 = rho;
        rho2[2] -= Fq::ONE;
        let (nf, nf2) = (
            nf_lineage(m, &pool, 5, &nk, &rho),
            nf_lineage(m, &pool, 6, &nk, &rho2),
        );
        assert_eq!(nf2, ln.get("nf2").fq::<8>());
        assert_ne!(nf, nf2);
    }
}

/// the compiled constants (params/sets/<set>/rust/pool_hash_<m>.rs) equal the generator's rows' `constants` (controller
/// call, Task 17: one generator, every language reads the same rows; a generator or stream drift shows here)
fn constants_match(m: PoolMatrix) {
    use pqzh_ligero::pool::{mds, p2};
    let k = pool_vectors(matrix(m));
    let c = k.get("constants");
    let v1 = |j: &J| -> Vec<u64> { j.arr().iter().map(|x| x.str().parse().unwrap()).collect() };
    let v2 = |j: &J| -> Vec<Vec<u64>> { j.arr().iter().map(v1).collect() };
    let rows = |a: &[[u64; 16]]| -> Vec<Vec<u64>> { a.iter().map(|r| r.to_vec()).collect() };
    let (rcf, rcp, me, mu, iv) = match m {
        PoolMatrix::Mds => (
            rows(&mds::RC_FULL),
            mds::RC_PART.to_vec(),
            rows(&mds::ME),
            mds::MU,
            mds::IV,
        ),
        PoolMatrix::P2 => (
            rows(&p2::RC_FULL),
            p2::RC_PART.to_vec(),
            rows(&p2::ME),
            p2::MU,
            p2::IV,
        ),
    };
    assert_eq!(v2(c.get("RC_FULL")), rcf, "RC_FULL");
    assert_eq!(v1(c.get("RC_PART")), rcp, "RC_PART");
    assert_eq!(v2(c.get("ME")), me, "ME");
    assert_eq!(v1(c.get("MU")), mu.to_vec(), "MU");
    assert_eq!(v1(c.get("IV")), iv.to_vec(), "IV");
}

#[test]
fn constants_match_mds() {
    constants_match(PoolMatrix::Mds);
}

#[test]
fn constants_match_p2() {
    constants_match(PoolMatrix::P2);
}

/// L0+L1 review cx C-4: a tag `>= q` panics (a caller's bug), never reduced to its residue; `q - 1` is accepted
#[test]
fn capacity_tag_below_q() {
    use pqzh_ligero::fq::Q;
    use pqzh_ligero::pool::capacity;
    let dom = [Fq(0); 6];
    assert_eq!(capacity(PoolMatrix::Mds, Q - 1, 1, &dom)[0], Fq(Q - 1));
    for t in [Q, Q + 7, u64::MAX] {
        let r = std::panic::catch_unwind(|| capacity(PoolMatrix::Mds, t, 1, &dom));
        assert!(r.is_err(), "tag {t}");
    }
}

/// L0+L1 review Fable R-5: a leaf past the last insert is refused by name, as `path` refuses it, not by a slice index
#[test]
#[should_panic(expected = "no leaf 1")]
fn leaf_past_the_end_named() {
    let mut t = Tree::new(PoolMatrix::Mds);
    t.insert([Fq::ZERO; 8]).unwrap();
    t.leaf(1);
}
