// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The fndsa512-multi export `pqz_fndsa_multi` (spec CTR-PQZ-0051; plan 2026-12-13-fndsa-multi-l01 Task 11): every
//! `kat` and `negative` row of smartcontracts/vectors/fndsa-multi/vectors.json through the C ABI; the statuses of
//! `pqz_precompile` (an input over the exported limit is status 1 with the 32 bytes zeroed, after the argument check
//! and before any decoding; bad arguments are status 2 with nothing written; a caught panic is status 3 with `…00`; a
//! node fault is status 4 with nothing written); the limit the library exports; the header; and no verifier in the
//! default build or the wallet module. Mutants `FNDSA_MULTI_TASK=t11`. UNAUDITED.

mod fndsa_common;

use std::fs;
use std::process::Command;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Mutex;

use fndsa_common::{field, num, opt_num, unhex, vectors};
use pqz_ffi::multi::{TEST_FAULT, TEST_PANIC};
use pqz_ffi::{
    pqz_fndsa_multi, pqz_fndsa_multi_max_input, PQZ_FFI_BAD_ARGS, PQZ_FFI_INTERNAL,
    PQZ_FFI_NODE_FAULT, PQZ_FFI_OK, PQZ_FFI_REVERT,
};

/// the hooks are process-wide: the tests that set them, and those whose answer they would change, run one at a time
static HOOKS: Mutex<()> = Mutex::new(());

/// (status, the 32 bytes after the call) over an `out` filled with 0xEE
fn call(input: &[u8]) -> (i32, [u8; 32]) {
    let mut out = [0xEE; 32];
    // SAFETY: `input` and `out` are valid for their lengths
    let s = unsafe { pqz_fndsa_multi(input.as_ptr(), input.len(), out.as_mut_ptr(), out.len()) };
    (s, out)
}

fn word(last: u8) -> [u8; 32] {
    let mut w = [0; 32];
    w[31] = last;
    w
}

/// an op-1 input of `len` bytes for `count` records, every other byte zero
fn input(count: u16, len: usize) -> Vec<u8> {
    let mut v = vec![0; len];
    v[0] = fndsa_multi::OP_VERIFY_512;
    v[1..3].copy_from_slice(&count.to_be_bytes());
    v
}

#[test]
fn every_row_gives_its_word() {
    let _g = HOOKS.lock().unwrap_or_else(|e| e.into_inner());
    let text = fs::read_to_string(vectors().join("fndsa-multi/vectors.json")).unwrap();
    let mut seen = Vec::new();
    // one row per line; the `kat` and `negative` rows carry `expect`, the prover-side rows do not
    for line in text.lines().filter(|l| opt_num(l, "expect").is_some()) {
        let want = word(u8::try_from(num(line, "expect")).unwrap());
        let got = call(&unhex(field(line, "input")));
        assert_eq!(got, (PQZ_FFI_OK, want), "{}", field(line, "id"));
        seen.push((field(line, "id").to_owned(), got));
    }
    assert_eq!(seen.len(), 21, "5 kat + 16 negative rows");
    // revision 2026-12-15 (plan Task 19): the N = 513 known answer is …01 and the cap's negative, count 1,025, is
    // status 0 with …00 (the C interface gives no diagnostic)
    for (id, want) in [
        ("kat-513", (PQZ_FFI_OK, word(1))),
        ("neg-count-1025", (PQZ_FFI_OK, word(0))),
    ] {
        assert!(seen.contains(&(id.to_owned(), want)), "{id}");
    }
}

#[test]
fn over_the_limit_is_status_1_with_the_word_zeroed() {
    let _g = HOOKS.lock().unwrap_or_else(|e| e.into_inner());
    // plan Task 20: the limit is hi(1,024) (548,244 = hi(512) before the cap rose to 1,024)
    let max = fndsa_multi::hi(1_024);
    assert_eq!(pqz_fndsa_multi_max_input(), max);
    assert_eq!(max, fndsa_multi::MAX_INPUT);
    assert_eq!(max, 1_028_154);
    assert_eq!(call(&input(1_024, max + 1)), (PQZ_FFI_REVERT, [0; 32]));
    // control: the limit itself decodes (a zero proof of 1,024 zero keys: a refusal, the word …00, status 0)
    assert_eq!(call(&input(1_024, max)), (PQZ_FFI_OK, word(0)));
}

/// Review A-1: a valid proof at the cap, count 1,024, through the export gives status 0 and `…01` (the vectors stop at
/// N = 513; a 1,024-signer row would be 1 MB). The inputs are the calibration corpus's `k10` files of count 1,024
/// (`fndsa-multi-vectors --corpus DIR`, the corpus Calibrate reads), at least one, else the test fails; the control: one
/// byte of the last proof flipped gives `…00`. Ignored by default (no corpus is committed):
/// `FNDSA_MULTI_CORPUS=DIR cargo test --release --features fndsa-multi,test-hooks --test fndsa_multi -- --ignored`.
#[test]
#[ignore = "reads the generated corpus in FNDSA_MULTI_CORPUS"]
fn a_valid_proof_at_1024_through_the_export_is_01() {
    let _g = HOOKS.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::path::PathBuf::from(
        std::env::var_os("FNDSA_MULTI_CORPUS").expect("FNDSA_MULTI_CORPUS"),
    )
    .join("k10");
    let mut last = Vec::new();
    for e in fs::read_dir(&dir).expect("the corpus's k10") {
        let input = fs::read(e.unwrap().path()).unwrap();
        if input.len() < 3 || u16::from_be_bytes([input[1], input[2]]) != 1_024 {
            continue;
        }
        assert_eq!(call(&input), (PQZ_FFI_OK, word(1)), "count 1,024");
        last = input;
    }
    assert!(
        !last.is_empty(),
        "no input of count 1,024 in {}",
        dir.display()
    );
    *last.last_mut().unwrap() ^= 1;
    assert_eq!(
        call(&last),
        (PQZ_FFI_OK, word(0)),
        "a flipped byte (control)"
    );
}

#[test]
fn bad_arguments_are_status_2_and_write_nothing() {
    let _g = HOOKS.lock().unwrap_or_else(|e| e.into_inner());
    let big = input(1_024, fndsa_multi::MAX_INPUT + 1);
    let mut out = [0xEE; 32];
    // SAFETY: every pointer is valid for its length or null
    unsafe {
        assert_eq!(
            pqz_fndsa_multi(std::ptr::null(), 5, out.as_mut_ptr(), 32),
            PQZ_FFI_BAD_ARGS
        );
        assert_eq!(
            pqz_fndsa_multi(big.as_ptr(), big.len(), std::ptr::null_mut(), 32),
            PQZ_FFI_BAD_ARGS
        );
        // the over-limit input with a bad argument: the argument check comes first
        assert_eq!(
            pqz_fndsa_multi(big.as_ptr(), big.len(), out.as_mut_ptr(), 31),
            PQZ_FFI_BAD_ARGS
        );
        assert_eq!(
            pqz_fndsa_multi(std::ptr::null(), big.len(), out.as_mut_ptr(), 32),
            PQZ_FFI_BAD_ARGS
        );
    }
    assert_eq!(out, [0xEE; 32]);
    // control: an empty input with good arguments is a verdict
    // SAFETY: null with length 0 is allowed
    assert_eq!(
        unsafe { pqz_fndsa_multi(std::ptr::null(), 0, out.as_mut_ptr(), 32) },
        PQZ_FFI_OK
    );
    assert_eq!(out, word(0));
}

#[test]
fn a_caught_panic_is_status_3_and_a_fault_status_4() {
    let _g = HOOKS.lock().unwrap_or_else(|e| e.into_inner());
    let inp = input(1, fndsa_multi::lo(1));
    TEST_PANIC.store(true, Relaxed);
    let p = call(&inp);
    TEST_PANIC.store(false, Relaxed);
    assert_eq!(p, (PQZ_FFI_INTERNAL, word(0)));
    TEST_FAULT.store(true, Relaxed);
    let f = call(&inp);
    TEST_FAULT.store(false, Relaxed);
    assert_eq!(f, (PQZ_FFI_NODE_FAULT, [0xEE; 32]));
    // control: without a hook the same input is a verdict
    assert_eq!(call(&inp), (PQZ_FFI_OK, word(0)));
}

#[test]
fn header_matches() {
    let h = include_str!("../pqz_ffi.h");
    let def = |name: &str| -> i64 {
        let l = h
            .lines()
            .find(|l| l.starts_with(&format!("#define {name} ")))
            .unwrap_or_else(|| panic!("{name}"));
        l.split_whitespace().nth(2).unwrap().parse().unwrap()
    };
    assert_eq!(
        def("PQZ_FNDSA_MULTI_OP_VERIFY_512"),
        i64::from(fndsa_multi::OP_VERIFY_512)
    );
    assert_eq!(
        def("PQZ_FNDSA_MULTI_OP_SELFTEST"),
        i64::from(pqz_ffi::multi::OP_SELFTEST)
    );
    // the limit is the library's, never a header literal
    assert!(!h.contains("#define PQZ_FNDSA_MULTI_MAX_INPUT"));
    assert!(h.contains(
        "int pqz_fndsa_multi (const uint8_t *input, size_t len, uint8_t *out, size_t out_len);"
    ));
    assert!(h.contains("size_t pqz_fndsa_multi_max_input (void);"));
}

/// `cargo tree` of `manifest` with `args`: whether the verifier crate is in the build
fn has_verifier(manifest: &str, args: &[&str]) -> bool {
    let o = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--offline",
            "--locked",
            "-e",
            "normal",
            "--prefix",
            "none",
            "--manifest-path",
            manifest,
        ])
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .any(|l| l.starts_with("fndsa-multi v"))
}

#[test]
fn default_and_wallet_builds_carry_no_verifier() {
    assert!(!has_verifier("Cargo.toml", &[]), "the default build");
    assert!(
        !has_verifier("wallet-wasm/Cargo.toml", &[]),
        "the wallet module"
    );
    // control: the node's library, with the feature
    assert!(has_verifier("Cargo.toml", &["--features", "fndsa-multi"]));
}
