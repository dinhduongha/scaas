// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What the taxed withdraw's test files share: the vectors, the parties, a block.
#![allow(dead_code)] // each test file uses a part

use ark_bls12_381::{Fr, G1Affine};
use ark_ec::{AffineRepr, CurveGroup};
use serde_json::Value;
use zether_pool::sigma::{zether_ua, Domain};
use zether_pool::tax_sigma::Parties;
use zether_prover::tax::{Block, PPM};

pub fn f(x: u64) -> Fr {
    Fr::from(x)
}

pub fn mul(p: G1Affine, x: Fr) -> G1Affine {
    (p * x).into_affine()
}

pub fn g() -> G1Affine {
    G1Affine::generator()
}

/// The key of account `i`: 0 the payee, 1 the tax account, 2 the fee payee, 3 another registered account, 8 the second auditor, 9 the
/// auditor.
pub fn key(i: u64) -> G1Affine {
    mul(g(), f(0x7ec0 + i))
}

pub fn load(name: &str) -> Value {
    let p = format!(
        "{}/../../../smartcontracts/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

pub fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}

pub fn num(v: &Value) -> u128 {
    v.as_str().unwrap().parse().unwrap()
}

/// The terms of a row's `words`; the parties are the test's accounts, `payId` the row's.
pub fn block(w: &Value) -> Block {
    let fee_leg = hx(&w["feePayee"]).iter().any(|b| *b != 0);
    parties_of(
        Block {
            tax_rate_lo: num(&w["taxRateLo"]),
            tax_floor: num(&w["taxFloor"]),
            tax_rate_hi: num(&w["taxRateHi"]),
            tax_cap: num(&w["taxCap"]),
            min_amt: num(&w["minAmt"]),
            fee_rate_lo: num(&w["feeRateLo"]),
            fee_floor: num(&w["feeFloor"]),
            ..Block::default()
        },
        fee_leg,
    )
}

pub fn parties_of(b: Block, fee_leg: bool) -> Block {
    Block {
        payee: zether_ua(&key(0)),
        tax_account: zether_ua(&key(1)),
        fee_payee: if fee_leg { zether_ua(&key(2)) } else { [0; 32] },
        ..b
    }
}

/// T1 at 10 %, with a fee leg above 1 %.
pub fn t1(fee_leg: bool) -> Block {
    parties_of(
        Block {
            tax_rate_lo: 100_000,
            tax_rate_hi: 100_000,
            fee_rate_lo: if fee_leg { 10_000 } else { 0 },
            ..Block::default()
        },
        fee_leg,
    )
}

/// T3: any tax above a floor.
pub fn t3(fee_leg: bool) -> Block {
    parties_of(
        Block {
            tax_rate_hi: PPM,
            tax_cap: u64::MAX as u128,
            ..Block::default()
        },
        fee_leg,
    )
}

pub fn domain() -> Domain {
    zether_pool::kat::domain()
}

pub const DIGEST: [u8; 32] = [0xd1; 32];

/// `p` with account 8 as its second auditor.
pub fn with_second(p: Parties) -> Parties {
    Parties {
        second: Some((key(8), zether_ua(&key(8)))),
        ..p
    }
}

/// The parties of a link of its own: bases with no known relation.
pub fn parties(fee_leg: bool, copies: bool) -> Parties {
    let base = |i: u64| {
        let p = zether_prover::curve::hash_to_g1_bls(&i.to_be_bytes(), b"zether-pool tax tests");
        let b = zether_prover::curve::encode_point::<zether_prover::curve::Bls12381>(&p);
        zether_pool::plonk::g1_from_bytes(&b.try_into().unwrap()).unwrap()
    };
    Parties {
        domain: domain(),
        legs: (0..2 + u64::from(fee_leg))
            .map(|i| (key(i), zether_ua(&key(i))))
            .collect(),
        y_a: copies.then(|| key(9)),
        key_epoch: 3,
        second: None,
        bases: (base(1), base(2), base(3)),
    }
}
