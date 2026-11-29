// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool hash vectors: the one generator (`pool_kat write`); the Rust test and the forge test read the same rows.

use crate::hash::{
    compress, expand, permute, sponge, St, Tree, D8, TAG_ADDR, TAG_CW, TAG_LEAF, TAG_NF,
};
use pqzh_ligero::fq::{Fq, Q};

/// the build's set's file, relative to this crate
pub fn path() -> String {
    format!(
        "../../../smartcontracts/evm/test/research/pool/poseidon2q-kat-{}.json",
        crate::params::SET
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
    let sp: Vec<String> = [(TAG_LEAF, 26), (TAG_NF, 16), (TAG_ADDR, 8), (TAG_CW, 10)]
        .iter()
        .map(|&(tag, n)| {
            let m = expand(&[b"pool-kat-sponge".as_slice(), &[tag as u8]].concat(), n);
            format!(
                "    {{\"tag\": {tag}, \"input\": {}, \"output\": {}}}",
                arr(&m),
                arr(&sponge(tag, &m))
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
