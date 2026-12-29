// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! scripts/bench: the aggregate of N FN-DSA-512 signatures over one 32-byte message, `prove` (which checks every signature and
//! its own proof) and `verify` as the precompile calls it: `fndsa_multi_bench <proves> <verifies> <N>...`. One JSON line per N,
//! run one N per process for its own peak. Keys and signatures are test material, made outside the clock. UNAUDITED.
#[path = "../tests/common/mod.rs"]
mod common;
#[path = "../../../scripts/bench/meter.rs"]
mod meter;

use common::{input, keypair, sign, Stream};

fn main() {
    let (np, nv) = (meter::count(1, 5), meter::count(2, 21));
    for a in std::env::args().skip(3) {
        let n: usize = a.parse().expect("a count of signatures");
        let mut s = Stream::new(b"scripts/bench/fndsa-multi");
        let message: [u8; 32] = s.bytes();
        let (keys, sigs): (Vec<_>, Vec<_>) = (0..n)
            .map(|_| {
                let k = keypair(&s.bytes());
                let sig = sign(&k.sk, &message, &s.bytes(), &s.bytes());
                (k.pk, sig)
            })
            .unzip();
        let k: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
        let g: Vec<&[u8]> = sigs.iter().map(Vec::as_slice).collect();
        let (p, proof) = meter::run(np, |_| {
            fndsa_multi::prove(&message, &k, &g).expect("proves")
        });
        let call = input(1, n as u16, &message, &keys, &proof);
        let (v, ()) = meter::run(nv, |_| fndsa_multi::verify(&call).expect("valid"));
        let numbers = [
            ("proof_bytes", proof.len()),
            ("stmt_bytes", call.len() - proof.len()),
            ("sigs_bytes", sigs.iter().map(Vec::len).sum()),
        ];
        let op = format!("aggregate of {n} FN-DSA-512 signatures");
        meter::line(&op, Some(&p), Some(&v), &numbers);
    }
}
