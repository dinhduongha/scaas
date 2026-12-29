// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What the taxed payment's test files share: the vectors, the accounts, a payment for a block.
#![allow(dead_code)] // each test file uses a part

use ark_ff::Zero;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::Value;
use zether_prover::curve::{Bls12381, Fr, G};
use zether_prover::elgamal::{encrypt, Ciphertext};
use zether_prover::keys::ZetherKey;
use zether_prover::tax::{Amounts, Block, PPM};
use zether_prover::tax_proof::TaxPayment;
use zether_prover::zether::{Binding, Header};

pub type C = Bls12381;

pub fn load(name: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/{name}",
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

/// The block of a row's `words`.
pub fn block(w: &Value) -> Block {
    let id = |k: &str| -> [u8; 32] { hx(&w[k]).try_into().unwrap() };
    Block {
        payee: id("payee"),
        tax_account: id("taxAccount"),
        fee_payee: id("feePayee"),
        tax_rate_lo: num(&w["taxRateLo"]),
        tax_floor: num(&w["taxFloor"]),
        tax_rate_hi: num(&w["taxRateHi"]),
        tax_cap: num(&w["taxCap"]),
        min_amt: num(&w["minAmt"]),
        fee_rate_lo: num(&w["feeRateLo"]),
        fee_floor: num(&w["feeFloor"]),
        pay_id: id("payId"),
        env_hash: id("envHash"),
    }
}

pub fn amounts(r: &Value) -> Amounts {
    Amounts {
        n: num(&r["N"]),
        t: num(&r["T"]),
        f: num(&r["F"]),
        fee: num(&r["fee"]),
    }
}

pub fn rng(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

/// Account 0 the sender, 1 the payee, 2 the tax account, 3 the fee payee, 9 the auditor.
pub fn key(account: u32) -> ZetherKey<C> {
    ZetherKey::conf(&[7u8; 64], 60, account).unwrap()
}

/// `acc` of account 0 holding `balance`.
pub fn acc_of(balance: u64) -> Ciphertext<C> {
    encrypt(&key(0).y, balance, &Fr::<C>::from(987_654_321u64)).unwrap()
}

/// A payment of `a` from account 0 to accounts 1, 2 and, with a fee leg, 3 under `b`'s terms, its party words set; `extra`
/// is what stays of the balance.
pub fn payment(b: &Block, a: Amounts, auditor: bool, extra: u64) -> TaxPayment<C> {
    let (payee, tax, fee_payee) = (key(1), key(2), key(3));
    let fee_leg = b.fee_leg();
    let balance = a.total() as u64 + extra;
    TaxPayment {
        header: Header {
            chain_id: 31337,
            chain_uid: [0x24; 32],
            token: [0x11; 20],
            binding: if auditor {
                Binding::Relayed([0x5d; 32])
            } else {
                Binding::Direct
            },
            send_counter: 3,
            acc_seq: 5,
            fee: a.fee as u64,
            beneficiary: if a.fee == 0 { [0; 32] } else { [0xbe; 32] },
            amount: 0,
            recipient: [0; 32],
            salt: [0; 16],
            memo_hash: [0; 32],
            valid_until_block: 1_000,
        },
        block: Block {
            payee: payee.ua(),
            tax_account: tax.ua(),
            fee_payee: if fee_leg { fee_payee.ua() } else { [0; 32] },
            env_hash: [0; 32],
            ..b.clone()
        },
        tax_class: 2,
        payee: (payee.y, a.n),
        tax: (tax.y, a.t),
        relay_fee: fee_leg.then_some((fee_payee.y, a.f)),
        token_auditor: if auditor { key(9).y } else { G::<C>::zero() },
        auditor,
        acc: acc_of(balance),
        balance,
        reference: None,
        envelopes: Vec::new(),
    }
}

/// The least amounts a block admits for a net of at least 1,234.
pub fn least(b: &Block) -> Amounts {
    let n = b.min_amt.max(1_234);
    Amounts {
        n,
        t: b.tax_rate_lo * n / PPM + b.tax_floor,
        f: if b.fee_leg() {
            b.fee_rate_lo * n / PPM + b.fee_floor
        } else {
            0
        },
        fee: 0,
    }
}
