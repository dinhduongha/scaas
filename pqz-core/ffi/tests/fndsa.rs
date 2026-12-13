// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Falcon verify export `pqz_fndsa_verify` (fndsa-precompile spec FP-3; the Merkle hash plan's Task 7b): every
//! `wire` row of smartcontracts/vectors/fndsa/verify.json through the C ABI; a length or header refusal makes no library
//! call (the `test-hooks` seam counts them); each falcon-rs return class through the seam; a panic and an unknown degree
//! are the fault status; falcon-rs's norm check as the export calls it at the bound and bound + 1. Mutants
//! `POOL_TASK=merkle-7b`. UNAUDITED.

mod fndsa_common;

use std::fs;

use falcon::round3::common::is_short;
use falcon::round3::falcon as r3;
use fndsa_common::{field, lengths, num, rows, unhex, vectors, KINDS};
use pqz_ffi::fndsa::hooks::{self, Force};
use pqz_ffi::fndsa::{PQZ_FNDSA_FAULT, PQZ_FNDSA_VERDICT_0, PQZ_FNDSA_VERDICT_1};
use pqz_ffi::pqz_fndsa_verify;

fn wire() -> Vec<String> {
    rows(
        &fs::read_to_string(vectors().join("fndsa/verify.json")).unwrap(),
        "wire",
    )
}

fn logn(kind: &str) -> u32 {
    if kind == "fndsa512" {
        9
    } else {
        10
    }
}

/// the export's status and this thread's library calls
fn call(logn: u32, input: &[u8]) -> (i32, usize) {
    hooks::reset();
    // SAFETY: `input` is valid for its length
    let s = unsafe { pqz_fndsa_verify(logn, input.as_ptr(), input.len()) };
    (s, hooks::calls())
}

/// a row's input at the kind (the first row of the class)
fn input_of(rs: &[String], kind: &str, class: &str) -> Vec<u8> {
    let r = rs
        .iter()
        .find(|l| field(l, "kind") == kind && field(l, "class") == class)
        .unwrap();
    unhex(field(r, "input"))
}

#[test]
fn wire_rows_through_export() {
    let rs = wire();
    let mut wrong = Vec::new();
    for r in &rs {
        let (s, _) = call(logn(field(r, "kind")), &unhex(field(r, "input")));
        let want = num(r, "expect") as i32;
        if s != want {
            wrong.push(format!("{} (status {s}, want {want})", field(r, "id")));
        }
    }
    assert!(wrong.is_empty(), "wire rows whose word differs: {wrong:?}");
    assert!(rs.len() > 100, "{} rows", rs.len());
}

/// a frame shorter than `PK + SIG` or with a wrong header at the fixed split: verdict 0 and no library call; every other
/// row exactly one (the valid controls among them)
#[test]
fn refusal_before_library_makes_no_call() {
    let rs = wire();
    let (mut refused, mut reached) = (0, 0);
    for r in &rs {
        let kind = field(r, "kind");
        let (pk, sig) = lengths(kind);
        let x = unhex(field(r, "input"));
        let n = logn(kind);
        let early = x.len() < pk + sig || u32::from(x[0]) != n || u32::from(x[pk]) != 0x30 + n;
        let (s, calls) = call(n, &x);
        let id = field(r, "id");
        if early {
            assert_eq!((s, calls), (PQZ_FNDSA_VERDICT_0, 0), "{id}");
            refused += 1;
        } else {
            assert_eq!(calls, 1, "{id}");
            reached += 1;
        }
    }
    // the short frames and the header rows of each kind by name (the pk and sig shifts land wherever their bytes fall:
    // the loop above classifies them)
    for c in [
        "frame-empty",
        "frame-short",
        "pk-header-other",
        "pk-header-high",
        "sig-header-other",
        "sig-header-unpadded",
    ] {
        for kind in KINDS {
            let (s, calls) = call(logn(kind), &input_of(&rs, kind, c));
            assert_eq!((s, calls), (PQZ_FNDSA_VERDICT_0, 0), "{kind} {c}");
        }
    }
    for kind in KINDS {
        let (s, calls) = call(logn(kind), &input_of(&rs, kind, "kat"));
        assert_eq!(
            (s, calls),
            (PQZ_FNDSA_VERDICT_1, 1),
            "{kind}: the valid control"
        );
    }
    assert!(
        refused >= 12 && reached > refused,
        "{refused} refused, {reached} reached"
    );
}

/// each falcon-rs return code through the seam (a header-valid input of each kind): success and the two refusal codes
/// are verdicts; every other code a fault, never a word
#[test]
fn return_class_mapping() {
    let rs = wire();
    let cases = [
        (0, PQZ_FNDSA_VERDICT_1),
        (r3::FALCON_ERR_FORMAT, PQZ_FNDSA_VERDICT_0),
        (r3::FALCON_ERR_BADSIG, PQZ_FNDSA_VERDICT_0),
        (r3::FALCON_ERR_SIZE, PQZ_FNDSA_FAULT),
        (r3::FALCON_ERR_BADARG, PQZ_FNDSA_FAULT),
        (r3::FALCON_ERR_INTERNAL, PQZ_FNDSA_FAULT),
        (r3::FALCON_ERR_RANDOM, PQZ_FNDSA_FAULT),
        (-99, PQZ_FNDSA_FAULT),
        (1, PQZ_FNDSA_FAULT),
    ];
    for kind in KINDS {
        for class in ["kat", "salt"] {
            let x = input_of(&rs, kind, class);
            for (code, want) in cases {
                hooks::reset();
                hooks::force(Some(Force::Code(code)));
                // SAFETY: `x` is valid for its length
                let s = unsafe { pqz_fndsa_verify(logn(kind), x.as_ptr(), x.len()) };
                let calls = hooks::calls();
                hooks::reset();
                assert_eq!((s, calls), (want, 1), "{kind} {class}: code {code}");
            }
        }
    }
}

#[test]
fn panic_is_fault() {
    let rs = wire();
    for kind in KINDS {
        let x = input_of(&rs, kind, "kat");
        hooks::reset();
        hooks::force(Some(Force::Panic));
        // SAFETY: `x` is valid for its length
        let s = unsafe { pqz_fndsa_verify(logn(kind), x.as_ptr(), x.len()) };
        hooks::reset();
        assert_eq!(s, PQZ_FNDSA_FAULT, "{kind}");
        assert_eq!(
            pqz_ffi::fndsa::verify(logn(kind), &x),
            PQZ_FNDSA_VERDICT_1,
            "{kind}: after"
        );
    }
}

/// a degree argument other than 9 or 10, and a null input with a length: the fault status, no library call
#[test]
fn unknown_degree_is_fault() {
    let rs = wire();
    for kind in KINDS {
        let x = input_of(&rs, kind, "kat");
        for bad in [0u32, 1, 8, 11, 0x39, 512, 1024, u32::MAX] {
            assert_eq!(call(bad, &x), (PQZ_FNDSA_FAULT, 0), "{kind}: degree {bad}");
        }
    }
    hooks::reset();
    // SAFETY: a null pointer with a length is refused before any read
    let s = unsafe { pqz_fndsa_verify(9, std::ptr::null(), 1) };
    assert_eq!((s, hooks::calls()), (PQZ_FNDSA_FAULT, 0));
    // SAFETY: a null pointer with length 0 is the empty frame
    let s = unsafe { pqz_fndsa_verify(9, std::ptr::null(), 0) };
    assert_eq!((s, hooks::calls()), (PQZ_FNDSA_VERDICT_0, 0));
}

/// falcon-rs's norm check (`common::is_short`, reached through `falcon_verify` / `verify_raw`) at `⌊β²⌋` and `⌊β²⌋ + 1`
/// per degree: `s2 = 1`, `‖s1‖² = T − 1`
#[test]
fn norm_predicate_controls() {
    for (logn, bound) in [(9u32, 34_034_726u64), (10, 70_265_242)] {
        let n = 1usize << logn;
        for (t, want) in [(bound, true), (bound + 1, false)] {
            let mut s1 = vec![0i16; n];
            let mut r = t - 1;
            for (i, x) in s1.iter_mut().enumerate() {
                let a = r.isqrt().min(6000);
                *x = if i % 2 == 0 { a as i16 } else { -(a as i16) };
                r -= a * a;
            }
            assert_eq!(r, 0);
            let mut s2 = vec![0i16; n];
            s2[0] = 1;
            assert_eq!(is_short(&s1, &s2, logn), want, "logn {logn}, norm {t}");
        }
    }
}
