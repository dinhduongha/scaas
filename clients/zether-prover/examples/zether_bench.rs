// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! scripts/bench: classical Zether (not the pool; BLS12-381) through the crate's public API, a release build without a test
//! feature: `zether_bench [proves, default 21] [verifies, default 21]`. One JSON line per operation: the prove and the verify
//! (the Rust mirror of the contract's verifier), each with its heap peak; the proof's and the statement's bytes. Funding a
//! shielded balance has no proof: the contract encrypts it. No taxed transfer: the crate has no prover for it yet. UNAUDITED.
#[path = "../../../scripts/bench/meter.rs"]
mod meter;

use ark_ff::Zero;
use rand_core::OsRng;
use zether_prover::bulletproofs::Gens;
use zether_prover::curve::{Bls12381 as B, Fr, G};
use zether_prover::elgamal::encrypt;
use zether_prover::keys::ZetherKey;
use zether_prover::schnorr::{verify_pop, zether_pop};
use zether_prover::zether::*;

const BALANCE: u64 = 1_000_000;

fn key(account: u32) -> ZetherKey<B> {
    ZetherKey::conf(&[7; 64], 60, account).expect("a key")
}

fn header(amount: u64) -> Header {
    Header {
        chain_id: 31337,
        chain_uid: [0x24; 32],
        token: [0x11; 20],
        binding: Binding::Direct,
        send_counter: 3,
        acc_seq: 5,
        fee: 300,
        beneficiary: [0x22; 32],
        amount,
        recipient: if amount > 0 { [0x33; 32] } else { [0; 32] },
        salt: [0; 16],
        memo_hash: [0; 32],
        valid_until_block: 1_000,
    }
}

fn main() {
    let (np, nv) = (meter::count(1, 21), meter::count(2, 21));
    let gens = Gens::<B>::new();
    let (from, to, auditor) = (key(0), key(1), key(2));
    let acc = encrypt(&from.y, BALANCE, &Fr::<B>::from(987_654_321u64)).expect("encrypts");
    let out = |op: &str, p: &meter::Stat, v: &meter::Stat, proof: usize, stmt: usize| {
        meter::line(
            op,
            Some(p),
            Some(v),
            &[("proof_bytes", proof), ("stmt_bytes", stmt)],
        );
    };

    let (p, pop) = meter::run(np, |_| zether_pop(&from, &mut OsRng).expect("signs"));
    let (v, _) = meter::run(nv, |_| verify_pop(&from.y, &pop).expect("valid"));
    out("registration (key proof)", &p, &v, pop.len(), 128);

    for (name, y_a) in [
        ("with auditor", auditor.y),
        ("without auditor", G::<B>::zero()),
    ] {
        let (p, (st, pf, _)) = meter::run(np, |_| {
            prove_transfer(
                &gens,
                &from,
                header(0),
                to.y,
                y_a,
                acc,
                BALANCE,
                250_000,
                &mut OsRng,
            )
            .expect("proves")
        });
        let (v, _) = meter::run(nv, |_| verify_transfer(&gens, &st, &pf).expect("valid"));
        let op = format!("confidential transfer, {name}");
        out(&op, &p, &v, pf.encode().len(), st.encode().len());
    }

    for m in [1, 2, 4, 8] {
        let legs: Vec<_> = (0..m).map(|j| (key(10 + j as u32).y, 1_000)).collect();
        let (p, (st, pf, _)) = meter::run(np, |_| {
            prove_transfer_multi(
                &gens,
                &from,
                header(0),
                0,
                TransferMode::Hash,
                &legs,
                auditor.y,
                acc,
                BALANCE,
                &mut OsRng,
            )
            .expect("proves")
        });
        let (v, _) = meter::run(nv, |_| {
            verify_transfer_multi(&gens, &st, &pf).expect("valid")
        });
        let legs = if m == 1 {
            "1 recipient".into()
        } else {
            format!("{m} recipients")
        };
        let op = format!("multi-recipient transfer, {legs}, with auditor");
        out(&op, &p, &v, pf.encode().len(), st.encode().len());
    }

    let (p, (st, pf, _)) = meter::run(np, |_| {
        prove_burn(&gens, &from, header(250_000), acc, BALANCE, &mut OsRng).expect("proves")
    });
    let (v, _) = meter::run(nv, |_| verify_burn(&gens, &st, &pf).expect("valid"));
    out(
        "burn (unshield)",
        &p,
        &v,
        pf.encode().len(),
        st.encode().len(),
    );
}
