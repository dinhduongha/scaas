// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Tasks 6 and 18 (CTR-PQZ-0051): a verdict does not depend on the calls before it, across `k` = 9 and 10. In one
//! process (this test binary, one test) N = 512 → 1,024 → 512 give the verdicts of a cold process: each proof verifies,
//! each with a flipped salt is rejected. Red case: with one wrapper kept per `k`, the second call would be refused
//! (`SetupSize`).
mod common;

use fndsa_multi::{verify, Refusal, FRAME_HEADER_BYTES};

#[test]
fn verdicts_do_not_depend_on_earlier_calls() {
    let first = common::fixture(b"fndsa-multi/test/sequence/a", 512, false);
    let second = common::fixture(b"fndsa-multi/test/sequence/b", 1024, false);
    for f in [&first, &second, &first] {
        let n = f.keys.len();
        assert_eq!(verify(&f.input()), Ok(()), "N = {n}");
        let mut bad = f.input();
        let at = bad.len() - f.proof.len() + FRAME_HEADER_BYTES;
        bad[at] ^= 1;
        assert_eq!(
            verify(&bad),
            Err(Refusal::Rejected),
            "N = {n}, flipped salt"
        );
    }
}
