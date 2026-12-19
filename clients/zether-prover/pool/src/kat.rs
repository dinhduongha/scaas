// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Test only (feature `test-hooks`): the known-answer cases shared by the vector generator, the wasm32 smoke and the
//! prove-cost harness (`bench`). Over the INSECURE seeded test string (ZAP-0035). UNAUDITED.

use crate::circuit::ragequit::{self, RagequitPublic, RagequitWit};
use crate::circuit::withdraw::{Variant, WithdrawWit};
use crate::keys::{preimage_plonk, preprocess_id};
use crate::note;
use crate::plonk;
use crate::setup::Powers;
use crate::sigma::{self, DepositStmt, Domain, WithdrawStmt};
use crate::tree::Tree;
use ark_bls12_381::{Fr, G1Affine};
use ark_ec::{AffineRepr, CurveGroup};
use sha2::{Digest, Sha256};

/// The test string's seed (`keys.json`'s `srsSeed`).
pub const SRS_SEED: u64 = 1;
/// The note's value.
pub const V: u64 = 1_000;
/// The withdrawn amount and the fee of the withdraw case.
pub const W: u64 = 600;
pub const FEE: u64 = 15;
/// The deposit's transfer opening `s` and its digest `D`.
pub const X_S: u64 = 0x5_0005;
pub const D: [u8; 32] = [0xd5; 32];

fn f(x: u64) -> Fr {
    Fr::from(x)
}

/// The withdraw variant of `circuitId` `id` (0–15).
pub fn var(id: u8) -> Variant {
    Variant {
        hidden: id & 8 != 0,
        creator: id & 4 != 0,
        association: id & 2 != 0,
        link: id & 1 != 0,
    }
}

/// The test chain's domain.
pub fn domain() -> Domain {
    Domain {
        chain_uid: [0x24; 32],
        chain_id: 22_779,
        token: [0x5f; 20],
    }
}

/// An honest note for every withdraw variant (the tests' case): not passed on, its leaf at index 2, its label's
/// association leaf at index 1.
pub fn withdraw_wit() -> WithdrawWit {
    let (ask, d, nk, rho, label) = (f(0xa5c), f(0xd1), f(0x5eed), f(7), f(0x1abe1));
    let a = note::owner(note::ivk(note::ak(ask), nk), d);
    let mut t = Tree::new();
    for i in 0..5u64 {
        t.insert(if i == 2 {
            note::leaf(V, label, note::pair_right(false, a, rho))
        } else {
            f(100 + i)
        })
        .unwrap();
    }
    let mut at = Tree::new();
    for i in 0..3u64 {
        at.insert(if i == 1 {
            note::assoc_leaf(label)
        } else {
            f(200 + i)
        })
        .unwrap();
    }
    WithdrawWit {
        v: V,
        w: W,
        label,
        ask,
        d,
        nk,
        rho,
        rho2: f(8),
        path: t.path(2).unwrap().0,
        index: 2,
        asp_path: at.path(1).unwrap().0,
        asp_index: 1,
        rho2_free: f(9),
        a2: f(0xa2),
        ..WithdrawWit::default()
    }
}

/// The withdraw statement of the withdraw case.
pub fn wstmt(valid_until: u64) -> WithdrawStmt {
    WithdrawStmt {
        domain: domain(),
        pool_id: f(0x9001),
        leg: 2,
        recipient: sigma::zether_ua(&(G1Affine::generator() * f(0x7ecf)).into_affine()),
        relayer: [0x22; 32],
        fee: FEE,
        valid_until,
        delivery_hash: [0; 32],
        y_rcpt: (G1Affine::generator() * f(0x7ecf)).into_affine(),
        y_a: Some((G1Affine::generator() * f(0xa0d1)).into_affine()),
        key_epoch: 3,
        credit_copy: true,
    }
}

/// The deposit statement opening `v` under `(X_S, H_pool)`.
pub fn dstmt(v: u64) -> DepositStmt {
    let g = G1Affine::generator();
    let h = (g * f(0x4a11)).into_affine();
    DepositStmt {
        domain: domain(),
        digest: D,
        h_pool: h,
        c_out: (g * f(v) + h * f(X_S)).into_affine(),
        d_out: (g * f(X_S)).into_affine(),
        label: f(0x1abe1),
        depositor: [0x33; 32],
        entry_ref: [0x44; 32],
    }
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
