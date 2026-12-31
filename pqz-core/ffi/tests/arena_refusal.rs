// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The C core stops the process when its arena runs out inside LaZer, so `pqzl-c` refuses the prover and the generic
//! verifier of a form whose computed need (`pqzl::relation_arena`) is over the arena, before it allocates anything; its
//! specialised verifier keeps the form, and the default Rust backend proves it. At n2048-kmax1024 that form is `aud2m81`
//! (R_TXM2, M = 8, A = 1, eight groups); at the other sets there is none. UNAUDITED.
use pqz_ffi::{fixture as fx, prove, stmt::aud2::AUD2_FORMS};

const LARGEST: &str = "aud2m81";

fn case(name: &str) -> (u8, Vec<u8>, Vec<u8>) {
    let i = AUD2_FORMS.iter().position(|f| f.name == name).unwrap();
    let c = fx::aud2_case(i).unwrap();
    (AUD2_FORMS[i].op, c.stmt, c.wit)
}

/// the default backend proves the form that the C core's arena does not hold
#[cfg(feature = "pqzl-rust")]
#[test]
fn rust_proves_the_form_the_c_core_refuses() {
    let (op, st, w) = case(LARGEST);
    let p = prove(op, &st, &w, &[7; 32]).unwrap();
    assert_eq!(pqz_ffi::pqzl::verify_fast(op, &st, &p), Ok(true));
}

#[cfg(not(feature = "pqzl-rust"))]
#[test]
fn c_refuses_by_name_what_its_arena_does_not_hold() {
    use pqz_ffi::{pqzl, NodeFault, ProveError};
    let forms: Vec<_> = AUD2_FORMS.iter().map(|f| (f.name, case(f.name))).collect();
    pqzl::drop_core(); // the fixture's encryptions started it
    let need = |c: &(u8, Vec<u8>, Vec<u8>)| pqzl::relation_arena(c.0, &c.1);
    let (over, fits): (Vec<_>, Vec<_>) = forms
        .iter()
        .partition(|f| need(&f.1) > pqzl::ARENA_BIG as u64);
    let names: Vec<_> = over.iter().map(|f| f.0).collect();
    let want: &[&str] = if pqzl::N == 2048 { &[LARGEST] } else { &[] };
    assert_eq!(names, want);
    for (n, (op, st, w)) in &over {
        // the form decides, not the witness: an empty one first, which the core itself refuses (code 3) before it proves
        for w in [&[], &w[..]] {
            let e = prove(*op, st, w, &[7; 32]).expect_err(n);
            assert_eq!(e, ProveError::PqzlArena(pqzl::ARENA_REFUSED), "{n}");
        }
        assert!(pqzl::ARENA_REFUSED.contains("pqzl-rust"));
        assert_eq!(pqzl::verify_generic(*op, st, &[0; 64]), Err(NodeFault));
        assert_eq!(pqzl::arena_bytes(), 0, "{n}: nothing was allocated");
        assert_eq!(pqzl::verify_fast(*op, st, &[0; 64]), Ok(false), "{n}");
    }
    // the control: the largest form that fits proves, on a core that keeps another relation's keys
    let small = &forms[0].1;
    prove(small.0, &small.1, &small.2, &[7; 32]).unwrap();
    let (n, (op, st, w)) = fits.into_iter().max_by_key(|f| need(&f.1)).unwrap();
    let p = prove(*op, st, w, &[7; 32]).unwrap_or_else(|e| panic!("{n}: {e:?}"));
    assert_eq!(pqzl::verify_generic(*op, st, &p), Ok(true), "{n}");
    assert_eq!(pqzl::verify_fast(*op, st, &p), Ok(true), "{n}");
}
