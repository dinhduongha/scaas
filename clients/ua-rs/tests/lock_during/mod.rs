// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `lock()` against a leased use of a pool slot's secret (CLI-UAL-0009; Codex P1-01), shared by the PQZ pool's test files.
//! Events only, no clock: the use pauses at a named point; `lock()` on another thread reports either that it found the lease
//! and waits, or that it returned.
use scaas_ua::facade::pqz_pool::{vectors_pqz_pool_pause_at, PqzPoolUse};
use scaas_ua::wallet::{vectors_before_lock_waits, vectors_pause_after_copy, Wallet};
use std::sync::mpsc;

/// `op` on another thread, paused at `point` of its leased use, `w` locked meanwhile: `lock()` waits for the use (it has not
/// returned while the use is paused) and returns once it went on. `op`'s result.
pub fn lock_during<T: Send>(point: PqzPoolUse, w: &Wallet, op: impl FnOnce() -> T + Send) -> T {
    let (in_tx, in_rx) = mpsc::channel();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let (lock_tx, lock_rx) = mpsc::channel();
    std::thread::scope(|s| {
        let a = s.spawn(move || {
            vectors_pqz_pool_pause_at(point);
            vectors_pause_after_copy(move || {
                in_tx.send(()).unwrap();
                go_rx.recv().unwrap();
            });
            op()
        });
        in_rx.recv().expect("the operation reached no such point");
        let locker = s.spawn(move || {
            let waits = lock_tx.clone();
            vectors_before_lock_waits(move || waits.send("waits").unwrap());
            w.lock();
            lock_tx.send("returned").unwrap();
        });
        // read, not asserted here: a failed assert inside the scope would leave `op` waiting for `go` forever
        let first = lock_rx.recv().unwrap();
        go_tx.send(()).unwrap();
        let r = a.join().unwrap();
        locker.join().unwrap();
        assert_eq!(first, "waits", "lock() returned during the use: {point:?}");
        r
    })
}
