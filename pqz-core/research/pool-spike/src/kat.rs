// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool hash vectors: the one generator (`pool_kat write`); the Rust test and the forge test read the same rows.

use crate::hash::{
    compress, expand, permute, sponge, St, Tree, D8, TAG_ADDR, TAG_CW, TAG_LEAF, TAG_NF,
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
    let sp: Vec<String> = [
        (TAG_LEAF, 26, pool),
        (TAG_NF, 16, nf),
        (TAG_ADDR, 8, crate::hash::NO_DOM),
        (TAG_CW, 10, pool),
    ]
    .iter()
    .map(|&(tag, n, dom)| {
        let m = expand(&[b"pool-kat-sponge".as_slice(), &[tag as u8]].concat(), n);
        format!(
            "    {{\"tag\": {tag}, \"dom\": {}, \"capacity\": {}, \"input\": {}, \"output\": {}}}",
            arr(&dom),
            arr(&crate::hash::capacity(tag, n, &dom)),
            arr(&m),
            arr(&sponge(tag, &dom, &m))
        )
    })
    .collect();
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
         \"tree\": {{\"depth\": 32, \"leaves\": [{}], \"roots\": [{}]}}\n}}\n",
        perm.join(",\n"),
        comp.join(",\n"),
        sp.join(",\n"),
        leaves.join(", "),
        roots.join(", ")
    )
}
