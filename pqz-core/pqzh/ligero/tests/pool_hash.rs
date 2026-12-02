// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool hash in pqzh (PQP-10, PQP-11, PQP-7; pqz-pool L0 Task 2) against the generator's hash rows
//! (smartcontracts/vectors/pqz-pool/<set>/hash-<m>.json, PQP-119 row 1). UNAUDITED.
mod common;

use common::{pool_vectors, J};
use pqzh_ligero::fq::Fq;
use pqzh_ligero::pool::{
    capacity, compress, nf_dom, nf_lineage, permute, pool_dom, root_of, sponge, tcompress, zeros,
    PoolMatrix, Tree, TreeFull, D8, HAS_POOL, TAG_ADDR, TAG_NF_LINEAGE,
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
    for i in 0..t.len() {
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
        let mut t = Tree::at(m, (1 << 32) - 1, fr.try_into().unwrap());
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
    }
}

/// Fable re-review R-1: the payer chooses rho; with rho = kappa_3 - kappa_10 the nullifier minus the address is not
/// the owner's nk (the capacity shifts nk, never rho)
#[test]
fn nf_lineage_shift() {
    for m in [PoolMatrix::Mds, PoolMatrix::P2] {
        let ln = pool_vectors(matrix(m));
        let pool: [Fq; 6] = ln.get("pool").get("dom").fq();
        let ln = ln.get("lineage");
        let nk: D8 = ln.get("nk").fq();
        let a = sponge(m, TAG_ADDR, &[Fq::ZERO; 6], &nk);
        let (ka, k10) = (
            capacity(m, TAG_ADDR, 8, &[Fq::ZERO; 6]),
            capacity(m, TAG_NF_LINEAGE, 16, &nf_dom(&pool, 5)),
        );
        let rho: D8 = std::array::from_fn(|i| ka[i] - k10[i]);
        assert_eq!(rho, ln.get("rho").fq::<8>());
        let nf = nf_lineage(m, &pool, 5, &nk, &rho);
        let shifted: D8 = std::array::from_fn(|i| nk[i] + k10[i]);
        assert_eq!(
            nf,
            compress(m, &rho, &shifted),
            "C_10(rho, nk) = C(rho, nk + kappa)"
        );
        assert_eq!(nf, ln.get("nf").fq::<8>());
        let diff: D8 = std::array::from_fn(|i| nf[i] - a[i]);
        assert_ne!(diff, nk, "nf - a = nk would give nk away");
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
