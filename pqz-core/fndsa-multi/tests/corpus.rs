// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 8 (CTR-PQZ-0054): the calibration corpus, generated and never committed
//! (`fndsa-multi-vectors --corpus DIR`), read from `FNDSA_MULTI_CORPUS`. Ignored by default (it reads 264 inputs up to
//! N = 1,024): `FNDSA_MULTI_CORPUS=DIR cargo test --release --test corpus -- --ignored`. All 33 inputs of a `k`, the
//! long one among them, are independent: no key, message or salt of one is in another (Task 19).
use std::collections::BTreeSet;
use std::path::PathBuf;

use fndsa_multi::{verify, FRAME_HEADER_BYTES, KEY_BYTES, PREFIX_BYTES, SALT_BYTES};

struct Parts {
    message: Vec<u8>,
    keys: Vec<Vec<u8>>,
    salts: Vec<Vec<u8>>,
    body: usize,
}

fn parts(input: &[u8], n: usize) -> Parts {
    assert_eq!(
        usize::from(u16::from_be_bytes([input[1], input[2]])),
        n,
        "count"
    );
    let proof = PREFIX_BYTES + KEY_BYTES * n;
    let salt = |i: usize| proof + FRAME_HEADER_BYTES + SALT_BYTES * i;
    Parts {
        message: input[3..PREFIX_BYTES].to_vec(),
        keys: (0..n)
            .map(|i| input[PREFIX_BYTES + KEY_BYTES * i..][..KEY_BYTES].to_vec())
            .collect(),
        salts: (0..n)
            .map(|i| input[salt(i)..salt(i + 1)].to_vec())
            .collect(),
        body: input.len() - salt(n),
    }
}

#[test]
#[ignore = "reads the generated corpus in FNDSA_MULTI_CORPUS"]
fn the_corpus_holds_valid_independent_inputs_and_a_long_one() {
    let dir = PathBuf::from(std::env::var_os("FNDSA_MULTI_CORPUS").expect("FNDSA_MULTI_CORPUS"));
    for k in 3..=10u32 {
        let n = 1usize << k;
        let read = |name: &str| std::fs::read(dir.join(format!("k{k}/{name}.bin"))).expect(name);
        let (mut keys, mut messages, mut salts, mut longest) =
            (BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), 0);
        for i in 0..33 {
            let name = if i < 32 {
                format!("{i:02}")
            } else {
                "long".into()
            };
            let input = read(&name);
            assert_eq!(verify(&input), Ok(()), "k = {k}, input {name}");
            let p = parts(&input, n);
            assert!(
                messages.insert(p.message),
                "k = {k}, input {name}: a message twice"
            );
            p.keys
                .into_iter()
                .for_each(|key| assert!(keys.insert(key), "k = {k}, input {name}: a key twice"));
            p.salts
                .into_iter()
                .for_each(|s| assert!(salts.insert(s), "k = {k}, input {name}: a salt twice"));
            if i < 32 {
                longest = longest.max(p.body);
            } else {
                assert!(
                    p.body >= longest,
                    "k = {k}: the long input's body is shorter than one of the 32"
                );
            }
        }
        println!("corpus k = {k}: 33 valid, distinct keys, messages and salts; longest body of the 32 {longest} B");
    }
}
