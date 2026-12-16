// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Review E-1 / D-C4 (CTR-PQZ-0051, 0052): every count from 1 to 1,024 builds its shapes, and an input of that count
//! with valid keys, the right header and a zero body is a named refusal, never `Fault`. One proof is made, of count 1,
//! only for its frame header; no count's proof is verified here: the 29 counts of `tests/verify.rs` prove; this covers
//! the other 995 counts' shapes. README "Faults: why no input reaches one".
mod common;

use aerie_falcon::protocol::manifest::CommitmentManifest;
use aerie_falcon::protocol::pcs::commitment_coefficient_counts_of;
use aerie_falcon::protocol::wire::stage_shapes;
use aerie_falcon::protocol::FalconDegree;
use aerie_falcon::{
    AggregationRecord, AggregationStatement, CanonicalPublicKeyBytes, Falcon512,
    FalconVerifierSetup,
};
use fndsa_multi::{verify, Refusal, FRAME_HEADER_BYTES, MAX_BODY, MAX_COUNT, OP_VERIFY_512};

const DEGREE: FalconDegree = FalconDegree::Falcon512;

#[test]
fn every_count_builds_its_shapes_and_a_zero_body_is_a_named_refusal() {
    let keys: Vec<Vec<u8>> = common::pool()[..MAX_COUNT]
        .iter()
        .map(|kp| kp.pk.clone())
        .collect();
    let message = [7_u8; 32];
    // the per-record header of a real proof (magic, version, degree byte), its record count set per count below
    let header =
        common::fixture(b"fndsa-multi/test/shapes", 1, false).proof[..FRAME_HEADER_BYTES].to_vec();
    let bases: Vec<FalconVerifierSetup<Falcon512>> = (3..=10)
        .map(|k| FalconVerifierSetup::<Falcon512>::new(1 << k).unwrap())
        .collect();
    for n in 1..=MAX_COUNT {
        let k = (n.next_power_of_two().trailing_zeros() as usize).max(3);
        let records = keys[..n]
            .iter()
            .map(|key| {
                AggregationRecord::new(
                    CanonicalPublicKeyBytes::<Falcon512>::parse(key).unwrap(),
                    message.to_vec(),
                )
            })
            .collect::<Result<Vec<_>, _>>()
            .unwrap_or_else(|e| panic!("count {n}: records {e:?}"));
        AggregationStatement::new(records).unwrap_or_else(|e| panic!("count {n}: statement {e:?}"));
        FalconVerifierSetup::<Falcon512>::from_derived_setup(
            n,
            bases[k - 3].akita().setup().clone(),
        )
        .unwrap_or_else(|e| panic!("count {n}: the wrapper over the setup of 2^{k}: {e:?}"));
        stage_shapes(DEGREE, n).unwrap_or_else(|e| panic!("count {n}: wire shape {e:?}"));
        let counts = commitment_coefficient_counts_of(DEGREE, n)
            .unwrap_or_else(|e| panic!("count {n}: commitment coefficient counts {e:?}"));
        let manifest = CommitmentManifest::for_batch_of(DEGREE, n).unwrap();
        assert_eq!(
            counts.len(),
            manifest.group_count(),
            "count {n}: commitment groups"
        );

        let mut frame = header.clone();
        frame[19..27].copy_from_slice(&(n as u64).to_le_bytes());
        frame.resize(FRAME_HEADER_BYTES + 40 * n, 0);
        for body in [1, MAX_BODY] {
            let input = common::input(
                OP_VERIFY_512,
                n as u16,
                &message,
                &keys[..n],
                &[&frame[..], &vec![0; body]].concat(),
            );
            let r = verify(&input);
            assert!(
                matches!(r, Err(e) if e != Refusal::Fault),
                "count {n}, a zero body of {body} B: {r:?}"
            );
        }
    }
}
