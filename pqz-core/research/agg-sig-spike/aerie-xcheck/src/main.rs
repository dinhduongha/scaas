// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! aerie-xcheck N: one Falcon-512 aggregate of N honest signatures (Aerie's own fixture generator, seed 1), proved and
//! verified on one thread; negative control: the proof against another honest batch (seed 2) must be rejected.
//! Prints one line "RESULT {json}".
use aerie::falcon::{prove_aggregate, verify_aggregate, Falcon512, FalconAggregateSetup};
use aerie_falcon_witness::honest::{honest_aggregation, SaltMode};
use std::time::Instant;

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .expect("usage: aerie-xcheck N")
        .parse()
        .expect("N");
    let t = Instant::now();
    let (st, wt) =
        honest_aggregation::<Falcon512>(n, 1, SaltMode::PerRecord).expect("honest batch");
    let (st_other, _) =
        honest_aggregation::<Falcon512>(n, 2, SaltMode::PerRecord).expect("second batch");
    let t_fixture = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let setup = FalconAggregateSetup::<Falcon512>::new(n).expect("setup");
    let t_setup = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let proof = prove_aggregate(&setup, &st, &wt).expect("prove");
    let t_prove = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let ok = verify_aggregate(setup.verifier(), &st, &proof).is_ok();
    let t_verify = t.elapsed().as_secs_f64();
    let other_rejected = verify_aggregate(setup.verifier(), &st_other, &proof).is_err();
    println!(
        "RESULT {{\"impl\": \"aerie\", \"arch\": \"{}\", \"n\": {n}, \"verify_ok\": {ok}, \"other_batch_rejected\": \
         {other_rejected}, \"t_fixture_s\": {t_fixture:.3}, \"t_setup_s\": {t_setup:.3}, \"t_prove_s\": {t_prove:.3}, \
         \"t_verify_s\": {t_verify:.4}, \"proof_bytes\": {}}}",
        std::env::consts::ARCH,
        proof.len()
    );
    std::process::exit(if ok && other_rejected { 0 } else { 1 });
}
