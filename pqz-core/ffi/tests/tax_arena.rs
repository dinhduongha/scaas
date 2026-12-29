// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The C core's verify-only arena (`ARENA_SMALL`) with every relation loaded, the eight forms of `R_TX_TAX` and
//! those of ops 18 and 19 among them, as in a
//! long-running verifier: at least 1.5 × the peak (CTR-PQZ-0010). Backend `pqzl-c` only: the Rust core has no arena. UNAUDITED.
#![cfg(not(feature = "pqzl-rust"))]
use pqz_ffi::{fixture as fx, pqzl, stmt};

#[test]
fn verify_arena_margin_with_every_relation() {
    let mut all: Vec<(String, u8, Vec<u8>, Vec<u8>)> = vec![];
    for c in fx::cases(&stmt::PQZL_ID).unwrap() {
        all.push((format!("{:?}", c.form), c.op(), c.stmt, c.wit));
    }
    for c in fx::multi_cases(&stmt::PQZL_ID, usize::MAX).unwrap() {
        all.push((c.name(), c.op(), c.stmt, c.wit));
    }
    for split in [false, true] {
        for c in fx::tax_cases(split).unwrap() {
            let op = stmt::tax::OP_TRANSFER_TAX;
            all.push((format!("R_TX_TAX {:?}", c.form), op, c.stmt, c.wit));
        }
    }
    for (i, f) in stmt::aud2::AUD2_FORMS.iter().enumerate() {
        let c = fx::aud2_case(i).unwrap();
        all.push((f.name.into(), f.op, c.stmt, c.wit));
    }
    let proofs: Vec<_> = all
        .iter()
        .map(|(n, op, s, w)| {
            // a form the C prover's arena does not hold (tests/arena_refusal.rs): no proof, but its keys and tables load
            if pqzl::relation_arena(*op, s) > pqzl::ARENA_BIG as u64 {
                return vec![0; 64];
            }
            pqz_ffi::prove(*op, s, w, &[7; 32]).unwrap_or_else(|e| panic!("{n}: {e:?}"))
        })
        .collect();
    assert!(pqzl::reinit(pqzl::ARENA_SMALL));
    for ((n, op, s, _), p) in all.iter().zip(&proofs) {
        assert_eq!(pqzl::verify_fast(*op, s, p), Ok(p.len() > 64), "{n}");
        eprintln!("{n}: arena peak {} B", pqzl::arena_peak());
    }
    assert_eq!(pqzl::arena_bytes(), pqzl::ARENA_SMALL);
    let (peak, size) = (pqzl::arena_peak(), pqzl::ARENA_SMALL);
    eprintln!(
        "{} relations: peak {peak} B, margin {:.2}",
        all.len(),
        size as f64 / peak as f64
    );
    assert!(2 * size >= 3 * peak, "arena margin under 1.5x");
}
