// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Test only (feature `test-hooks`): the known-answer cases shared by the vector generator and the wasm32 smoke. Over
//! the INSECURE seeded test string (ZAP-0035). UNAUDITED.

use crate::circuit::ragequit::{self, RagequitPublic, RagequitWit};
use crate::keys::{preimage_plonk, preprocess_id};
use crate::note;
use crate::plonk;
use crate::setup::Powers;
use ark_bls12_381::Fr;
use sha2::{Digest, Sha256};

/// The test string's seed (`keys.json`'s `srsSeed`).
pub const SRS_SEED: u64 = 1;
/// The note's value.
pub const V: u64 = 1_000;

fn f(x: u64) -> Fr {
    Fr::from(x)
}

/// The ragequit case of `proofs.json` (`LINEAGE` without `creator`, `CREATOR` with), its note at index 2.
pub fn ragequit_case(creator: bool) -> (RagequitPublic, RagequitWit) {
    let (ask, nk, d, rho, label) = (f(0xa5c), f(0x5eed), f(0xd1), f(7), f(0x1abe1));
    let a = note::owner(note::ivk(note::ak(ask), nk), d);
    let pool = f(0x9001);
    let nf = if creator {
        note::nf_creator(rho, 2, pool)
    } else {
        note::nf_lineage(nk, 2, pool)
    };
    (
        RagequitPublic {
            leaf: note::leaf(V, label, note::pair_right(false, a, rho)),
            index: f(2),
            label,
            v: f(V),
            nf,
            pool_id: pool,
            ctx: f(0xc0_7e47),
        },
        RagequitWit {
            ask,
            nk,
            d,
            rho,
            a,
            passed: false,
        },
    )
}

/// Review Z-26 (Fable X-4): circuit 17's key and its seeded proof made from scratch on the running target (the test
/// string's first 1,027 powers, the generator's seed 57), verified there: the key's ZAP-0009 digest and the proof's bytes,
/// which on every target equal `keys.json` row 17 and `proofs.json`'s circuit 17 row.
pub fn ragequit17() -> Result<([u8; 32], Vec<u8>), String> {
    let e = |x: &dyn core::fmt::Debug| format!("{x:?}");
    let srs = Powers::test_insecure(1_024 + 3, 2, SRS_SEED)
        .srs()
        .map_err(|x| e(&x))?;
    let (pk, vk, cm) = preprocess_id(&srs, 17).map_err(|x| e(&x))?;
    let digest: [u8; 32] = Sha256::digest(preimage_plonk(17, &vk, &cm)).into();
    let (p, w) = ragequit_case(true);
    let c = ragequit::build(true, &p, Some(w)).map_err(|x| e(&x))?;
    let proof = plonk::prove_seeded(&pk, &c, &[], [57; 32])
        .map_err(|x| e(&x))?
        .0;
    if !plonk::verify(&vk, &p.inputs(), &[], &proof) {
        return Err("the proof made here does not verify here".into());
    }
    Ok((digest, proof.to_bytes()))
}
