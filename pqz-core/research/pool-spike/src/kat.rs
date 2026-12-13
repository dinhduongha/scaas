// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool hash vectors: the one generator (`pool_kat write`); the Rust test and the forge test read the same rows.

use crate::hash::{
    compress, expand, permute, sponge, tcompress, St, Tree, D8, TAG_ADDR, TAG_ASP, TAG_COMMIT,
    TAG_CW, TAG_LABEL, TAG_LEAF, TAG_LINK, TAG_NF, TAG_NF_LINEAGE, TAG_PAD, TAG_PRE, TAG_RHO_NEXT,
};
use pqzh_ligero::fq::{Fq, Q};

/// the build's set's file, relative to this crate
pub fn path() -> String {
    format!(
        "../../../smartcontracts/evm/test/research/pool/poseidon2q-kat-{}{}.json",
        crate::params::SET,
        if crate::params::VARIANT == "p2" {
            "-p2"
        } else {
            ""
        }
    )
}

fn arr(v: &[Fq]) -> String {
    let s: Vec<String> = v.iter().map(|x| x.0.to_string()).collect();
    format!("[{}]", s.join(", "))
}

fn d8(v: &[Fq]) -> D8 {
    v.try_into().unwrap()
}

/// the JSON text (deterministic)
pub fn json() -> String {
    let mut ins: Vec<St> = vec![[Fq::ZERO; 16], [Fq(Q - 1); 16]];
    for i in [0, 15] {
        let mut u = [Fq::ZERO; 16];
        u[i] = Fq::ONE;
        ins.push(u);
    }
    for k in 0..8u8 {
        ins.push(
            expand(&[b"pool-kat-perm".as_slice(), &[k]].concat(), 16)
                .try_into()
                .unwrap(),
        );
    }
    let perm: Vec<String> = ins
        .iter()
        .map(|x| {
            let mut y = *x;
            permute(&mut y);
            format!("    {{\"input\": {}, \"output\": {}}}", arr(x), arr(&y))
        })
        .collect();
    let comp: Vec<String> = (0..4u8)
        .map(|k| {
            let v = expand(&[b"pool-kat-comp".as_slice(), &[k]].concat(), 16);
            let (l, r) = (d8(&v[..8]), d8(&v[8..]));
            format!(
                "    {{\"left\": {}, \"right\": {}, \"output\": {}}}",
                arr(&l),
                arr(&r),
                arr(&compress(&l, &r))
            )
        })
        .collect();
    // the domains as the relations use them: a pool's constant (leaf, c_w), with the leaf index 5 (nullifier), none
    // (address)
    let pool = crate::hash::pool_dom(&[0x76; 32], &[0x22; 20]);
    let nf = crate::hash::nf_dom(&pool, 5);
    // the spike's relations' rows first (unchanged), then the pool spec's uses (hash review F-7): its 19-word leaf,
    // the CREATOR nullifier, the association leaf, the label, the CREATOR chain
    let sp: Vec<String> = [
        (TAG_LEAF, 26, pool, "spike leaf H_1(v_lo, v_hi, label, a, rho)", false),
        (TAG_NF, 16, nf, "spike LINEAGE nullifier H_2(nk || rho)", false),
        (TAG_ADDR, 8, crate::hash::NO_DOM, "address H_3(nk)", false),
        (TAG_CW, 10, pool, "amount commitment H_4(w_lo, w_hi, rho_w)", false),
        (TAG_LEAF, 19, pool, "leaf H_1(v_lo, v_hi, beta, label, p)", true),
        (TAG_NF, 8, nf, "CREATOR nullifier H_2(rho)", true),
        (TAG_ASP, 8, pool, "association leaf H_5(label)", true),
        (TAG_LABEL, 1, pool, "label H_6(depositNo)", true),
        (TAG_RHO_NEXT, 8, pool, "CREATOR chain H_8(rho)", true),
    ]
    .iter()
    .map(|&(tag, n, dom, what, spec)| {
        let seed = if spec {
            [b"pool-kat-sponge".as_slice(), &[tag as u8, n as u8]].concat()
        } else {
            [b"pool-kat-sponge".as_slice(), &[tag as u8]].concat()
        };
        let m = expand(&seed, n);
        format!(
            "    {{\"tag\": {tag}, \"len\": {n}, \"use\": \"{what}\", \"dom\": {}, \"capacity\": {}, \"input\": {}, \
             \"output\": {}}}",
            arr(&dom),
            arr(&crate::hash::capacity(tag, n, &dom)),
            arr(&m),
            arr(&sponge(tag, &dom, &m))
        )
    })
    .collect();
    // the tagged compressions C_tag(x, y; dom) = C(x, y + capacity(tag, 16, dom)) (owner 2026-11-30, hash review F-1)
    let salt: [Fq; 2] = expand(b"pool-kat-salt", 2).try_into().unwrap();
    let mut beta1 = [Fq::ZERO; 8];
    beta1[0] = Fq::ONE;
    let mut n5 = [Fq::ZERO; 8];
    n5[0] = Fq(5);
    let tc: Vec<String> = [
        (TAG_PRE, pool, "precommitment p = C_7(a, rho)", None),
        (TAG_PAD, crate::hash::pad_dom(&pool, salt), "CREATOR value pad C_9(rho', nf), salt in the domain", None),
        (TAG_NF_LINEAGE, nf, "LINEAGE nullifier C_10(rho, nk): x = rho, y = nk (the shifted block), leaf index 5", None),
        (TAG_COMMIT, pool, "step-1 commitment c = C_11(p, (beta = 1, 0^7))", Some(beta1)),
        (TAG_LINK, pool, "the auditor link's commitment cl = C_12(rho_l, (n = 5, 0^7))", Some(n5)),
    ]
    .iter()
    .map(|&(tag, dom, what, y)| {
        let v = expand(&[b"pool-kat-tc".as_slice(), &[tag as u8]].concat(), 16);
        let x = d8(&v[..8]);
        let y = y.unwrap_or_else(|| d8(&v[8..]));
        format!(
            "    {{\"tag\": {tag}, \"use\": \"{what}\", \"dom\": {}, \"capacity\": {}, \"x\": {}, \"y\": {}, \
             \"output\": {}}}",
            arr(&dom),
            arr(&crate::hash::capacity(tag, 16, &dom)),
            arr(&x),
            arr(&y),
            arr(&tcompress(tag, &dom, &x, &y))
        )
    })
    .collect();
    // Fable re-review R-1, R-2: the LINEAGE nullifier on the payer's crafted rho = kappa_3 - kappa_10 (nf - a must not
    // be nk) and on rho2 = rho shifted by the index difference in word 2 at leaf 6 (must not share the nullifier)
    let nk = d8(&expand(b"pool-kat-lineage-nk", 8));
    let (dom2, cap_a) = (
        crate::hash::nf_dom(&pool, 6),
        crate::hash::capacity(TAG_ADDR, 8, &crate::hash::NO_DOM),
    );
    let (cap, cap2) = (
        crate::hash::capacity(TAG_NF_LINEAGE, 16, &nf),
        crate::hash::capacity(TAG_NF_LINEAGE, 16, &dom2),
    );
    let rho: D8 = std::array::from_fn(|i| cap_a[i] - cap[i]);
    let mut rho2 = rho;
    rho2[2] -= Fq::ONE;
    let lineage = format!(
        "{{\"use\": \"R-1: nf - a != nk for the crafted rho; R-2: nf != nf2\", \"nk\": {}, \"a\": {}, \"capacityA\": {}, \
         \"rho\": {}, \"dom\": {}, \"capacity\": {}, \"nf\": {}, \"rho2\": {}, \"dom2\": {}, \"capacity2\": {}, \"nf2\": {}}}",
        arr(&nk),
        arr(&sponge(TAG_ADDR, &crate::hash::NO_DOM, &nk)),
        arr(&cap_a),
        arr(&rho),
        arr(&nf),
        arr(&cap),
        arr(&crate::hash::nf_lineage(&pool, 5, &nk, &rho)),
        arr(&rho2),
        arr(&dom2),
        arr(&cap2),
        arr(&crate::hash::nf_lineage(&pool, 6, &nk, &rho2))
    );
    let mut t = Tree::new();
    let mut leaves = vec![];
    let mut roots = vec![arr(&t.root)];
    for k in 0..5u8 {
        let leaf = d8(&expand(&[b"pool-kat-leaf".as_slice(), &[k]].concat(), 8));
        t.insert(leaf);
        leaves.push(arr(&leaf));
        roots.push(arr(&t.root));
    }
    format!(
        "{{\n  \"q\": {Q},\n  \"permute\": [\n{}\n  ],\n  \"compress\": [\n{}\n  ],\n  \"sponge\": [\n{}\n  ],\n  \
         \"tcompress\": [\n{}\n  ],\n  \"lineage\": {},\n  \"tree\": {{\"depth\": 32, \"leaves\": [{}], \"roots\": [{}]}}\n}}\n",
        perm.join(",\n"),
        comp.join(",\n"),
        sp.join(",\n"),
        tc.join(",\n"),
        lineage,
        leaves.join(", "),
        roots.join(", ")
    )
}
