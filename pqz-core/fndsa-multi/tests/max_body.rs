// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 6 (CTR-PQZ-0047): `MAX_BODY` is derived from the wire grammar. The body after the 27-byte header and the
//! salts (`aerie-falcon` `wire::read_proof_body`) is: the commitments (fixed by the count), the PIOP frames (fixed
//! except the projection's Rice section, at most `MAX_ENCODED_BYTES`, and the LEB128 work nonces, each at most its
//! difficulty's maximum width), an LE64 length, then Akita's argument string, at most Akita's schedule bound for the
//! selected row (`expanded_schedule_proof_bound`: fixed messages, every nonce at its maximum width, the terminal
//! response at its cap). So for an honest proof of count `n`:
//! `max(n) = body − rice − nonces − akita + MAX_ENCODED_BYTES + Σ nonce maxima + akita bound`,
//! and `MAX_BODY` is the largest `max(n)` over `k` = 3 to 10.
mod common;

use aerie_falcon::protocol::manifest::{CommitmentManifest, PcsFamily};
use aerie_falcon::protocol::pcs::commitment_coefficient_counts_of;
use aerie_falcon::protocol::projection::MAX_ENCODED_BYTES;
use aerie_falcon::protocol::wire::{decode_pcs_proof, stage_shapes, HEADER_BYTES};
use aerie_falcon::protocol::zero_extension::pcs_length;
use aerie_falcon::protocol::FalconDegree;
use aerie_falcon::substrate::{Width14Config, Width4Config};
use akita_params::{PolynomialGroupLayout, ScheduleLookupKey};
use akita_transcript::{nonce_max_bytes, GRINDING_NONCE_SLACK_BITS};
use fndsa_multi::MAX_BODY;

const DEGREE: FalconDegree = FalconDegree::Falcon512;

/// Akita's byte bound for the schedule row the verifier selects at count `n` (the key as Aerie's
/// `pcs::verifier_group_profiles_of` builds it).
fn akita_bound(n: usize) -> usize {
    let manifest = CommitmentManifest::for_batch_of(DEGREE, n).unwrap();
    let layout = |d: &aerie_falcon::protocol::manifest::GroupDescriptor| {
        PolynomialGroupLayout::new(
            pcs_length(d.logical_cells).trailing_zeros() as usize,
            d.logical_polynomials,
        )
    };
    let (last, pre) = manifest.groups().split_last().unwrap();
    let precommitteds = pre
        .iter()
        .map(|d| match d.family {
            PcsFamily::Width14 => Width14Config::commitment_profile(layout(d)).unwrap(),
            PcsFamily::Width4 => Width4Config::commitment_profile(layout(d)).unwrap(),
        })
        .collect();
    let key = ScheduleLookupKey {
        final_group: layout(last),
        precommitteds,
    };
    let row = Width4Config::catalog().unwrap().resolve_key(&key).unwrap();
    akita_schedules::expanded_schedule_proof_bound(
        &key,
        row.schedule(),
        &akita_config::policy_of::<Width4Config>(),
    )
    .unwrap()
}

fn nonce_max(difficulty: u32) -> usize {
    if difficulty == 0 {
        0
    } else {
        nonce_max_bytes(u8::try_from(difficulty).unwrap() + GRINDING_NONCE_SLACK_BITS)
    }
}

/// (honest body, largest decodable body) at count `n`.
fn body_max(n: usize) -> (usize, usize) {
    let f = common::fixture(
        format!("fndsa-multi/test/max-body/{n}").as_bytes(),
        n,
        false,
    );
    let body = f.proof.len() - HEADER_BYTES - 40 * n;
    let d = decode_pcs_proof(DEGREE, &f.proof).unwrap();
    let commits: usize = commitment_coefficient_counts_of(DEGREE, n)
        .unwrap()
        .iter()
        .map(|c| 8 * c)
        .sum();
    let rice = d.proof.projection_outputs.encoded_len().unwrap();
    let (nonces, akita) = (d.proof.piop_work.len(), d.proof.pcs.len());
    let fixed_piop = body - commits - rice - nonces - 8 - akita;
    let g = stage_shapes(DEGREE, n).unwrap().grinding;
    let nonces_max = nonce_max(g.mu)
        + nonce_max(g.tau)
        + g.gamma.iter().map(|&d| nonce_max(d)).sum::<usize>()
        + g.rounds * g.sumcheck.iter().map(|&d| nonce_max(d)).sum::<usize>();
    let akita_max = akita_bound(n);
    assert!(
        rice <= MAX_ENCODED_BYTES && nonces <= nonces_max && akita <= akita_max,
        "N = {n}: an honest part over its bound"
    );
    let max = commits + fixed_piop + MAX_ENCODED_BYTES + nonces_max + 8 + akita_max;
    println!(
        "N = {n}: body {body} (commitments {commits}, PIOP fixed {fixed_piop}, Rice {rice} / {MAX_ENCODED_BYTES}, nonces \
         {nonces} / {nonces_max}, Akita {akita} / {akita_max}); largest decodable {max}"
    );
    (body, max)
}

#[test]
fn max_body_is_the_largest_decodable_body() {
    let mut largest = 0;
    for k in 3..=10 {
        // both ends of each k: the padded shape, so the figure, is the same
        let low = if k == 3 { 1 } else { (1 << (k - 1)) + 1 };
        let (at_top, at_low) = (body_max(1 << k).1, body_max(low).1);
        assert_eq!(at_low, at_top, "k = {k}: N = {low} and N = {}", 1 << k);
        largest = largest.max(at_top);
    }
    assert_eq!(MAX_BODY, largest, "MAX_BODY is the derived figure");
}
