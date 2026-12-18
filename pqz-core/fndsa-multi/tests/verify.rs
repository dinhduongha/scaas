// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 6 (CTR-PQZ-0045, 0047, 0051, 0052): `verify` on the precompile layout gives valid or exactly one named
//! refusal; each refusal beside its unchanged control; the length bounds; the Akita setup of `2^k` for every count.
mod common;

use aerie_falcon::{verify_aggregate, Falcon512, FalconVerifierSetup};
use common::{fixture, Fixture};
use fndsa_multi::{
    hi, lo, verify, Refusal, FRAME_HEADER_BYTES, MAX_BODY, MAX_COUNT, MAX_INPUT, PREFIX_BYTES,
    SALT_BYTES,
};
use std::sync::OnceLock;

fn eight() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| fixture(b"fndsa-multi/test/eight", 8, false))
}

/// `input` with `edit` applied, verified.
fn edited(f: &Fixture, edit: impl FnOnce(&mut Vec<u8>)) -> Result<(), Refusal> {
    let mut v = f.input();
    edit(&mut v);
    verify(&v)
}

const PROOF_AT: usize = PREFIX_BYTES + 897 * 8;

#[test]
fn control_verifies() {
    assert_eq!(verify(&eight().input()), Ok(()));
}

#[test]
fn op_other_than_verify_512_is_bad_op() {
    for op in [0u8, 2, 3, 255] {
        assert_eq!(
            edited(eight(), |v| v[0] = op),
            Err(Refusal::BadOp),
            "op {op}"
        );
    }
    assert_eq!(verify(&[]), Err(Refusal::BadOp));
}

#[test]
fn count_out_of_range_is_bad_count() {
    let f = eight();
    for count in [0u16, 1_025, u16::MAX] {
        assert_eq!(
            edited(f, |v| v[1..3].copy_from_slice(&count.to_be_bytes())),
            Err(Refusal::BadCount),
            "count {count}"
        );
    }
    // controls: 513 and 1,024 are counts (kat-8's length is then outside their bounds)
    for count in [513u16, 1_024] {
        assert_eq!(
            edited(f, |v| v[1..3].copy_from_slice(&count.to_be_bytes())),
            Err(Refusal::BadLength),
            "count {count}"
        );
    }
    assert_eq!(verify(&[1]), Err(Refusal::BadLength));
}

#[test]
fn length_bounds_are_the_specs() {
    let f = eight();
    let header = &f.input()[..PREFIX_BYTES + 897 * 8];
    let with_len = |len: usize| {
        let mut v = header.to_vec();
        v.resize(len, 0);
        verify(&v)
    };
    assert_eq!(
        lo(8),
        PREFIX_BYTES + 897 * 8 + FRAME_HEADER_BYTES + SALT_BYTES * 8 + 1
    );
    assert_eq!(
        hi(8),
        PREFIX_BYTES + 897 * 8 + FRAME_HEADER_BYTES + SALT_BYTES * 8 + MAX_BODY
    );
    assert_eq!(with_len(lo(8) - 1), Err(Refusal::BadLength));
    assert_eq!(
        with_len(hi(8) + 1),
        Err(Refusal::BadLength),
        "a body one byte over MAX_BODY: refused before decoding"
    );
    assert_ne!(with_len(lo(8)), Err(Refusal::BadLength));
    assert_ne!(with_len(hi(8)), Err(Refusal::BadLength));
    // hi(count) = MAX_INPUT - 937 (1,024 - count): the one exported limit
    assert_eq!((MAX_COUNT, MAX_INPUT), (1_024, 1_028_154));
    for count in [1, 8, 511, 512, 513, 1_023, 1_024] {
        assert_eq!(hi(count), MAX_INPUT - 937 * (MAX_COUNT - count));
    }
    // over the limit: refused for every op and count, from the length alone
    let mut over = vec![1u8, 0x02, 0x00];
    over.resize(MAX_INPUT + 1, 0);
    assert_eq!(verify(&over), Err(Refusal::ProofTooLong));
    over[0] = 7;
    assert_eq!(verify(&over), Err(Refusal::ProofTooLong));
    over.truncate(MAX_INPUT);
    assert_eq!(verify(&over), Err(Refusal::BadOp));
}

/// `count` pool keys, then zeros to `len` bytes.
fn zeros_after_keys(count: usize, len: usize) -> Vec<u8> {
    let keys: Vec<Vec<u8>> = common::pool()[..count]
        .iter()
        .map(|kp| kp.pk.clone())
        .collect();
    let mut v = common::input(1, count as u16, &[0; 32], &keys, &[]);
    v.resize(len, 0);
    v
}

/// The bounds at 1,024 (revision 2026-12-15, CTR-PQZ-0052): `lo(1,024)` and `hi(1,024)` are accepted lengths (then
/// refused by their content), one byte outside each is refused by its length. At `count` = 512 the old `hi(512)`
/// (548,244) + 166 is an accepted length and + 167 is not: `MAX_BODY` is one figure for every `k`.
#[test]
fn length_bounds_at_1024_and_the_166_byte_band_at_512() {
    let by_content = |r: Result<(), Refusal>| {
        matches!(
            r,
            Err(Refusal::BadKey { .. } | Refusal::BadFrame | Refusal::Rejected)
        )
    };
    for len in [lo(1_024), hi(1_024)] {
        let r = verify(&zeros_after_keys(1_024, len));
        assert!(by_content(r), "count 1,024, {len} B: {r:?}");
    }
    assert_eq!(
        verify(&zeros_after_keys(1_024, lo(1_024) - 1)),
        Err(Refusal::BadLength)
    );
    assert_eq!(
        verify(&zeros_after_keys(1_024, hi(1_024) + 1)),
        Err(Refusal::ProofTooLong)
    );
    let old_hi_512 = 548_244;
    let r = verify(&zeros_after_keys(512, old_hi_512 + 166));
    assert!(by_content(r), "count 512, old hi(512) + 166: {r:?}");
    assert_eq!(
        verify(&zeros_after_keys(512, old_hi_512 + 167)),
        Err(Refusal::BadLength)
    );
}

#[test]
fn bad_keys_name_their_record() {
    let f = eight();
    let key = |i: usize| PREFIX_BYTES + 897 * i;
    assert_eq!(
        edited(f, |v| v[key(3)] = 0x0a),
        Err(Refusal::BadKey { index: 3 }),
        "the Falcon-1024 key header"
    );
    // coefficient 0 of record 5 set to q = 12289 (14 bits, big-endian bit order)
    assert_eq!(
        edited(f, |v| {
            v[key(5) + 1] = 0xc0;
            v[key(5) + 2] = (v[key(5) + 2] & 0x03) | (0b000001 << 2);
        }),
        Err(Refusal::BadKey { index: 5 })
    );
    // control: q - 1 = 12288 is a key (the proof is then for another key: rejected, not a bad key)
    assert_eq!(
        edited(f, |v| {
            v[key(5) + 1] = 0xc0;
            v[key(5) + 2] &= 0x03;
        }),
        Err(Refusal::Rejected)
    );
}

#[test]
fn frames_other_than_the_round3_per_record_frame_are_bad_frame() {
    let f = eight();
    let p = PROOF_AT;
    assert_eq!(
        edited(f, |v| v[p..p + 16].copy_from_slice(b"aerie/falcon/v1p")),
        Err(Refusal::BadFrame),
        "upstream magic"
    );
    assert_eq!(
        edited(f, |v| v[p + 16] = 2),
        Err(Refusal::BadFrame),
        "wire version 2"
    );
    assert_eq!(
        edited(f, |v| v[p + 18] = 10),
        Err(Refusal::BadFrame),
        "degree byte 10"
    );
    assert_eq!(
        edited(f, |v| v[p + 19] = 7),
        Err(Refusal::BadFrame),
        "record count 7 for count 8"
    );
    assert_eq!(
        edited(f, |v| v.push(0)),
        Err(Refusal::BadFrame),
        "one trailing byte"
    );
    assert_eq!(
        edited(f, |v| {
            v.pop();
        }),
        Err(Refusal::BadFrame),
        "the body cut by one byte"
    );
    // count one less, the last key dropped, the proof unchanged
    let g = Fixture {
        keys: f.keys[..7].to_vec(),
        message: f.message,
        signatures: vec![],
        proof: f.proof.clone(),
    };
    assert_eq!(verify(&g.input()), Err(Refusal::BadFrame));
}

#[test]
fn the_common_salt_frame_is_bad_frame() {
    let f = fixture(b"fndsa-multi/test/common", 2, true);
    let statement = common::statement(&f.keys, &f.message);
    let setup = FalconVerifierSetup::<Falcon512>::new(2).unwrap();
    verify_aggregate(&setup, &statement, &f.proof)
        .expect("control: Aerie accepts the common-salt proof");
    assert_eq!(verify(&f.input()), Err(Refusal::BadFrame));
}

#[test]
fn a_changed_statement_or_salt_is_rejected() {
    let f = eight();
    assert_eq!(
        edited(f, |v| v[3] ^= 1),
        Err(Refusal::Rejected),
        "one message bit"
    );
    assert_eq!(
        edited(f, |v| v[PROOF_AT + FRAME_HEADER_BYTES] ^= 1),
        Err(Refusal::Rejected),
        "one salt bit"
    );
    let other = &common::pool()[common::POOL - 1].pk;
    assert_eq!(
        edited(f, |v| v[PREFIX_BYTES + 897 * 2..PREFIX_BYTES + 897 * 3]
            .copy_from_slice(other)),
        Err(Refusal::Rejected),
        "one key replaced by another valid key"
    );
    let mut swapped = Fixture {
        keys: f.keys.clone(),
        message: f.message,
        signatures: vec![],
        proof: f.proof.clone(),
    };
    swapped.keys.swap(1, 6);
    let s = |i: usize| FRAME_HEADER_BYTES + SALT_BYTES * i;
    let (a, b) = (s(1), s(6));
    let salts = swapped.proof.clone();
    swapped.proof[a..a + SALT_BYTES].copy_from_slice(&salts[b..b + SALT_BYTES]);
    swapped.proof[b..b + SALT_BYTES].copy_from_slice(&salts[a..a + SALT_BYTES]);
    assert_eq!(
        verify(&swapped.input()),
        Err(Refusal::Rejected),
        "two records swapped"
    );
}

#[test]
fn the_n64_answer_longer_than_the_proof_bound_is_accepted() {
    let f = fixture(b"fndsa-multi/test/sixty-four", 64, false);
    let v = f.input();
    assert!(v.len() > FRAME_HEADER_BYTES + SALT_BYTES * 64 + MAX_BODY);
    assert_eq!(verify(&v), Ok(()));
}

/// The Akita setup of `2^k` serves every count of that `k`: `verify` (its setup of `2^k`, the wrapper for the count)
/// and a setup built for that count alone give the same verdict, on the proof and on the proof with a flipped salt.
#[test]
fn the_setup_of_2_pow_k_serves_every_count() {
    let mut counts: Vec<usize> = (1..=8).collect();
    for k in 4..=10 {
        let (lo_n, hi_n) = ((1usize << (k - 1)) + 1, 1usize << k);
        counts.extend([lo_n, (lo_n + hi_n) / 2, hi_n]);
    }
    for n in counts {
        let f = fixture(format!("fndsa-multi/test/setup/{n}").as_bytes(), n, false);
        let alone = FalconVerifierSetup::<Falcon512>::new(n).unwrap();
        let statement = common::statement(&f.keys, &f.message);
        assert_eq!(verify(&f.input()), Ok(()), "N = {n}");
        verify_aggregate(&alone, &statement, &f.proof)
            .unwrap_or_else(|e| panic!("N = {n}, setup alone: {e:?}"));
        let mut bad = f.proof.clone();
        bad[FRAME_HEADER_BYTES] ^= 1;
        let refused = Fixture {
            proof: bad.clone(),
            keys: f.keys.clone(),
            message: f.message,
            signatures: vec![],
        };
        assert_eq!(
            verify(&refused.input()),
            Err(Refusal::Rejected),
            "N = {n}, flipped salt"
        );
        assert!(
            verify_aggregate(&alone, &statement, &bad).is_err(),
            "N = {n}, flipped salt, setup alone"
        );
    }
}
