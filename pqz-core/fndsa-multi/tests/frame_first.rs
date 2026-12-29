// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Review A-1 (CTR-PQZ-0052: the frame's magic, version, degree byte and record count `= count` are checked before
//! any cryptography): in a fresh process (this test binary, one test), a frame with a wrong version, a wrong degree
//! byte or a record count other than `count` is `BadFrame` and leaves the setup of its `2^k` unbuilt; the right header
//! (control) builds it. Feature `test-hooks` (`setup_built`).
mod common;

use fndsa_multi::{setup_built, verify, Refusal, FRAME_HEADER_BYTES, OP_VERIFY_512};

#[test]
fn a_bad_frame_header_is_refused_before_the_setup_is_built() {
    const COUNT: usize = 5; // k = 3
    let keys: Vec<Vec<u8>> = common::pool()[..COUNT]
        .iter()
        .map(|kp| kp.pk.clone())
        .collect();
    let message = [3_u8; 32];
    let mut header = b"aerie/falcon/r3p".to_vec();
    header.extend_from_slice(&1_u16.to_le_bytes()); // the wire version
    header.push(9); // the degree byte of Falcon-512
    header.extend_from_slice(&(COUNT as u64).to_le_bytes());
    assert_eq!(header.len(), FRAME_HEADER_BYTES);
    let input = |edit: &dyn Fn(&mut Vec<u8>)| {
        let mut frame = header.clone();
        edit(&mut frame);
        frame.resize(FRAME_HEADER_BYTES + 40 * COUNT + 1, 0);
        common::input(OP_VERIFY_512, COUNT as u16, &message, &keys, &frame)
    };
    assert!(!setup_built(3), "a fresh process");
    for (name, edit) in [
        (
            "wire version 2",
            &(|f: &mut Vec<u8>| f[16] = 2) as &dyn Fn(&mut Vec<u8>),
        ),
        ("degree byte 10", &|f: &mut Vec<u8>| f[18] = 10),
        ("record count 6 for count 5", &|f: &mut Vec<u8>| f[19] = 6),
    ] {
        assert_eq!(verify(&input(edit)), Err(Refusal::BadFrame), "{name}");
        assert!(!setup_built(3), "{name}: the setup of 2^3 built");
    }
    // control: the right header passes the check, the setup is built, the zero body does not decode
    assert_eq!(verify(&input(&|_| {})), Err(Refusal::BadFrame), "control");
    assert!(setup_built(3), "control: the setup of 2^3 built");
}
