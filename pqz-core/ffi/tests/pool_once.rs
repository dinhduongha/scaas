// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Op 15's first calls at once (L0+L1 review cx L-5 = E-4): eight threads miss the empty cache together; the digest is
//! computed once (`selftest::POOL_COMPUTES`), every caller gets it. A process of its own (an empty cache). UNAUDITED.
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Barrier};

use pqz_ffi::selftest;

#[test]
fn pool_digest_computed_once() {
    let n = 8;
    let b = Arc::new(Barrier::new(n));
    let hs: Vec<_> = (0..n)
        .map(|_| {
            let b = b.clone();
            std::thread::spawn(move || {
                b.wait();
                selftest::pool_digest()
            })
        })
        .collect();
    let ds: Vec<_> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(ds.iter().all(|d| *d == ds[0] && d.is_ok()), "{ds:?}");
    assert_eq!(selftest::POOL_COMPUTES.load(Relaxed), 1, "computed once");
    selftest::pool_digest().unwrap();
    assert_eq!(selftest::POOL_COMPUTES.load(Relaxed), 1, "the cache");
}
