// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A check whose subject is that it returns at all: a decode with no bound on its input runs for hours, not milliseconds.

use std::future::Future;
use std::sync::mpsc;
use std::time::Duration;

/// `f`'s end, on a thread and a runtime of its own; without one in a minute the test fails by `what`, not by a runner's
/// deadline. The thread is left to the process's exit.
pub fn in_time<F: Future<Output = ()>>(what: &str, f: impl FnOnce() -> F + Send + 'static) {
    let (done, end) = mpsc::channel();
    let t = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(f());
        let _ = done.send(());
    });
    match end.recv_timeout(Duration::from_secs(60)) {
        Ok(()) => (),
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("no end in 60 s: {what}"),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            std::panic::resume_unwind(t.join().unwrap_err()) // the check's own failure
        }
    }
}
