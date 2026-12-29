//! PQZL: one API over two interchangeable backends (CTR-PQZ-0009), byte-for-byte equal (same proofs, same verdicts):
//! - feature `pqzl-rust` (the default since owner 2026-10-18): the crate `pqzl` (`pqz-core/pqzl/rust`, safe Rust),
//!   module [`rust`];
//! - feature `pqzl-c`: the C core (libpqz, built by build.rs), module [`c`]; the backend when `pqzl-rust` is off.
//!   With both features on, `pqzl::` is the Rust backend and `pqzl::c` the C core (the differential tests and the
//!   fuzz mode `pqzl-diff` run both in one binary).
//!
//! Both run every call under one process-wide lock, on one worker thread with a fixed 16 MiB stack (natively; wasm32
//! runs it in place, its stack is the module's): the core's stack use (the prover's frames exceed a test thread's
//! 2 MiB) never depends on the caller's thread, e.g. a .NET thread-pool thread of 1.5 MiB. The worker is created at
//! the first call and kept; if it dies (a job panicked past its catch, or the channel broke) the call is a node fault
//! and the next call creates a new one. Per call only the job's box and its channel messages are allocated (small,
//! fixed size).
//!
//! Node faults (controller 2026-10-14): a core or worker that cannot be set up and a worker job that died are not
//! properties of the input: `Err(NodeFault)`, which the precompile entry reports as `PQZ_FFI_NODE_FAULT` with no
//! output. The backends add their own: running out of memory inside the core (the C core: arena allocation,
//! `pqz_init`, arena exhaustion; the Rust core: `Error::Memory` from a verifier).
#[cfg(feature = "test-hooks")]
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

#[cfg(not(any(feature = "pqzl-rust", feature = "pqzl-c")))]
compile_error!("pqz-ffi needs a PQZL backend: feature `pqzl-rust` (the default) or `pqzl-c`");

#[cfg(feature = "pqzl-c")]
pub mod c;
#[cfg(feature = "pqzl-rust")]
pub mod rust;

#[cfg(not(feature = "pqzl-rust"))]
pub use c::*;
#[cfg(feature = "pqzl-rust")]
pub use rust::*;

/// A fault of this node, not of the input: no result (the host must not treat the input as invalid).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeFault;

/// Test hook (feature `test-hooks`, never in a production build): a worker that refuses every job.
#[cfg(feature = "test-hooks")]
pub static TEST_FAIL_WORKER: AtomicBool = AtomicBool::new(false);
/// Test hook: the n-th core call from now finds no worker, once (0: off), so that a fault can follow calls that ran.
#[cfg(feature = "test-hooks")]
pub static TEST_FAIL_WORKER_AT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// The largest PQZL op 7 M that `crate::prove` proves on wasm32; verify has no such limit. C backend: per set
/// (set.toml [pqzl_c] wasm_max_legs, pqz-stmt `C_WASM_MAX_LEGS`; review R4-C1: 4 for every set before, while the C
/// core's wasm32 peak with every relation loaded exceeds the 512 MiB arena at M = 4 at n2816-kmax65536, and the R0
/// review fix's audited groups raise it at n2048 / n2304). Rust backend 8 = `pqzl::WASM_MAX_LEGS` (port plan Task 12,
/// owner 2026-10-18 "if it is enough, raise it": run `d6`, the M = 8 wasm32 prove peaks at 117.4 MiB, CTR-PQZ-0009).
pub const WASM_PQZL_MAX_LEGS: usize = if cfg!(feature = "pqzl-rust") {
    8
} else {
    pqz_stmt::C_WASM_MAX_LEGS
};
/// The worker thread's stack (pqz_bench runs the core on an 8 MiB main thread, the wasm builds on an 8 MiB stack).
pub const STACK: usize = 16 << 20;

/// pqz-stmt's `MAX_PROOF_PQZL` (review R4-C7: one literal; the Rust backend's const assert ties it to
/// `::pqzl::MAX_PROOF`, the C backend's test `header_matches` to `PQZ_MAX_PROOF` of `pqzl/src/pqz.h`)
pub const MAX_PROOF: usize = pqz_stmt::MAX_PROOF_PQZL;
/// the limit of the two ids with the second auditor (owner 2026-12-29), the longest PQZL proof: a proof buffer's size
pub const MAX_PROOF_AUD2: usize = pqz_stmt::aud2::MAX_PROOF_AUD2;
/// the parameter set's ring dimension and object sizes (pqz-stmt, feature `set-<set>`; v3: 2,048 / 16,384 B)
pub const N: usize = pqz_stmt::N;
pub const PK_BYTES: usize = pqz_stmt::PK_BYTES;
pub const CT_BYTES: usize = PK_BYTES + 128;

type Job = Box<dyn FnOnce() + Send + 'static>;

/// The thread every core call runs on (native): one job at a time, under the backend's lock.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
struct Worker {
    jobs: std::sync::mpsc::Sender<Job>,
    done: std::sync::mpsc::Receiver<bool>,
}

/// Runs `job` on the worker and waits for it; `None` if the worker cannot be created or the job panicked (the worker
/// survives a panicking job).
#[cfg(not(target_arch = "wasm32"))]
fn on_worker<R: Send>(w: &mut Option<Worker>, f: impl FnOnce() -> R + Send) -> Option<R> {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::mpsc::channel;
    #[cfg(feature = "test-hooks")]
    if TEST_FAIL_WORKER.load(Relaxed)
        || TEST_FAIL_WORKER_AT.try_update(Relaxed, Relaxed, |n| n.checked_sub(1)) == Ok(1)
    {
        return None;
    }
    if w.is_none() {
        let (jobs, rx) = channel::<Job>();
        let (tx, done) = channel();
        std::thread::Builder::new()
            .name("pqz-core".into())
            .stack_size(STACK)
            .spawn(move || {
                for j in rx {
                    if tx.send(catch_unwind(AssertUnwindSafe(j)).is_ok()).is_err() {
                        break;
                    }
                }
            })
            .ok()?;
        *w = Some(Worker { jobs, done });
    }
    let wk = w.as_ref()?;
    let mut out = None;
    let job: Box<dyn FnOnce() + Send + '_> = Box::new(|| out = Some(f()));
    // SAFETY: the job borrows from this frame; it is erased to 'static only to cross the channel, and this function
    // does not return before the worker has finished with it: `done.recv()` returns after the job ran (or was
    // dropped: the worker exited, then `recv` errors after the drop).
    let job: Job = unsafe { std::mem::transmute::<Box<dyn FnOnce() + Send + '_>, Job>(job) };
    if wk.jobs.send(job).is_err() || !wk.done.recv().unwrap_or(false) {
        *w = None;
        return None;
    }
    out
}

#[cfg(target_arch = "wasm32")]
fn on_worker<R: Send>(_: &mut Option<Worker>, f: impl FnOnce() -> R + Send) -> Option<R> {
    Some(f())
}

/// `encrypt`'s result: `u` and one `v` per recipient.
#[cfg(feature = "prove")]
pub type Encrypted = (Box<[u8; PK_BYTES]>, Vec<[u8; 128]>);

/// A key pair from a seed (pq-zero-knowledge.md §4.2, `pqz_keygen`).
pub struct Key {
    pub pk: Box<[u8; PK_BYTES]>,
    pub s: Box<[i8; N]>,
    pub e: Box<[i16; N]>,
    /// the counter of the accepted attempt (§4.2)
    pub ctr: u32,
}

/// One encryption to `pks.len()` recipients from `seed_enc` (§4.2, `pqz_enc_seed`): `u`, one `v` per recipient, and
/// the short vectors (the prover's witness).
pub struct Enc {
    pub u: Box<[u8; PK_BYTES]>,
    pub vs: Vec<[u8; 128]>,
    pub r: Box<[i8; N]>,
    pub e1: Box<[i16; N]>,
    pub e2: Vec<[i16; 16]>,
    /// the counter of the accepted attempt (§4.2)
    pub ctr: u32,
}

/// One `R_TXM` encryption (P6-ANON §4, D13): per group `g < ⌈M/s⌉` (s = S_AUD with the auditor, 4 without; R0-1) one
/// `enc` from `enc_group_seed(seed_enc, g)` to the group's legs, then (group 0) `pk_f`, then (auditor on) the group's
/// auditor copies, the copy of the group's i-th leg at window i (`enc_win`); the result re-sorted into the statement's
/// and the witness's leg order.
pub struct EncMulti {
    /// `(u_g, r_g, e1_g)` per group (the `Enc` of group g; its `vs` / `e2` are also in `v`, `e2`, … below)
    pub groups: Vec<Enc>,
    /// `v_j`, `e2_j` per leg
    pub v: Vec<[u8; 128]>,
    pub e2: Vec<[i16; 16]>,
    pub v_f: [u8; 128],
    pub e2_f: [i16; 16],
    /// auditor copies `v_{a,j}`, `e2_{a,j}` per leg (empty with the auditor off)
    pub v_a: Vec<[u8; 128]>,
    pub e2_a: Vec<[i16; 16]>,
    /// the second auditor's copies `v_{c,j}`, `e2_{c,j}` in leg order (SAU-0020; empty without one, one on a taxed payment)
    pub v_c: Vec<[u8; 128]>,
    pub e2_c: Vec<[i16; 16]>,
}

/// A window's decryption: the digits' coefficients and the noise
pub type Decrypted = ([i64; 16], [i64; 16]);

/// Clears a secret buffer (review 3w u3-3, as the cores' `Wiped`): plain stores plus `black_box`, best effort; copies
/// the compiler or the allocator made (moves, spills, a reallocated buffer) are not reached.
pub(crate) fn clear<T: Default + Copy>(x: &mut [T]) {
    x.fill(T::default());
    std::hint::black_box(&*x);
}

/// The secret key and its noise are cleared on drop (review 3w u3-3); `pk` is public.
impl Drop for Key {
    fn drop(&mut self) {
        clear(&mut self.s[..]);
        clear(&mut self.e[..]);
    }
}

/// The encryption randomness and noise are cleared on drop (review 3w u3-3), and `vs` too: at zero digits, or beside another
/// ciphertext of the same randomness, they are masks that give the digits, whatever exit drops them (Codex X1-2, X2-2).
impl Drop for Enc {
    fn drop(&mut self) {
        clear(&mut self.r[..]);
        clear(&mut self.e1[..]);
        clear(&mut self.e2[..]);
        clear(self.vs.as_flattened_mut());
    }
}

/// The leg, balance and auditor-copy noise are cleared on drop (review 3w u3-3), and the ciphertexts as in [`Enc`]; each group's
/// `Enc` clears itself.
impl Drop for EncMulti {
    fn drop(&mut self) {
        clear(&mut self.e2[..]);
        clear(&mut self.e2_f[..]);
        clear(&mut self.e2_a[..]);
        clear(&mut self.e2_c[..]);
        clear(self.v.as_flattened_mut());
        clear(self.v_a.as_flattened_mut());
        clear(self.v_c.as_flattened_mut());
        clear(&mut self.v_f[..]);
    }
}

/// `legs` = `(pk_j, digits of a_j)` in leg order, `d_f` = the new balance's digits. `Ok(None)`, the verdict on the inputs: no
/// leg, `Enc`'s own refusal, or two equal keys. `Err(NodeFault)`: a fault of this process, no verdict. Two of the keys
/// (`pk_f`, every leg's, `pk_a`) equal: the contract refuses that statement (KV-9 `_distinct`, `KeyReused`), and
/// equal keys under one randomness publish digit differences (review 3w u3-4); the cores refuse an equal key at an
/// equal window within one encryption too.
pub fn enc_multi(
    pk_f: &[u8; PK_BYTES],
    d_f: [u8; 16],
    legs: &[(&[u8; PK_BYTES], [u8; 16])],
    pk_a: Option<&[u8; PK_BYTES]>,
    seed_enc: &[u8; 32],
) -> Result<Option<EncMulti>, NodeFault> {
    let per = pqz_stmt::legs_per_group(pk_a.is_some());
    multi_to(pk_f, d_f, legs, pk_a, None, per, seed_enc)
}

/// [`enc_multi`] with the second auditor's key (`R_TXM2`, SAU-0022): every leg has a copy for it at the leg's window, drawn after
/// its group's auditor copies, and a group holds `S_AUD` legs, with both auditors `S_AUD2`. The equal-key refusal covers it.
pub fn enc_multi_aud2(
    pk_f: &[u8; PK_BYTES],
    d_f: [u8; 16],
    legs: &[(&[u8; PK_BYTES], [u8; 16])],
    pk_a: Option<&[u8; PK_BYTES]>,
    pk_c: &[u8; PK_BYTES],
    seed_enc: &[u8; 32],
) -> Result<Option<EncMulti>, NodeFault> {
    let per = match pk_a {
        Some(_) => pqz_stmt::aud2::S_AUD2,
        None => pqz_stmt::S_AUD,
    };
    multi_to(pk_f, d_f, legs, pk_a, Some(pk_c), per, seed_enc)
}

fn multi_to(
    pk_f: &[u8; PK_BYTES],
    d_f: [u8; 16],
    legs: &[(&[u8; PK_BYTES], [u8; 16])],
    pk_a: Option<&[u8; PK_BYTES]>,
    pk_c: Option<&[u8; PK_BYTES]>,
    per: usize,
    seed_enc: &[u8; 32],
) -> Result<Option<EncMulti>, NodeFault> {
    let m = legs.len();
    let keys: Vec<&[u8; PK_BYTES]> = std::iter::once(pk_f)
        .chain(legs.iter().map(|l| l.0))
        .chain(pk_a)
        .chain(pk_c)
        .collect();
    if (1..keys.len()).any(|k| keys[..k].contains(&keys[k])) {
        return Ok(None);
    }
    let copies = pk_a.is_some() as usize + pk_c.is_some() as usize;
    let mut out = EncMulti {
        // room for all of it: a list that grew would leave its old copy uncleared
        groups: Vec::with_capacity(m.div_ceil(per)),
        v: Vec::with_capacity(m),
        e2: Vec::with_capacity(m),
        v_f: [0; 128],
        e2_f: [0; 16],
        v_a: Vec::with_capacity(m),
        e2_a: Vec::with_capacity(m),
        v_c: Vec::with_capacity(m),
        e2_c: Vec::with_capacity(m),
    };
    for (g, grp) in legs.chunks(per).enumerate() {
        let n = grp.len();
        // the digits (secret), at their final capacity and cleared before the drop (early audit 2026-12-02, PQH-3)
        let cap = n + (g == 0) as usize + copies * n;
        let (mut pks, mut msgs) = (Vec::with_capacity(cap), Vec::with_capacity(cap));
        for l in grp {
            pks.push(l.0);
            msgs.push(l.1);
        }
        if g == 0 {
            pks.push(pk_f);
            msgs.push(d_f);
        }
        let mut win = vec![0u8; pks.len()];
        for a in pk_a.into_iter().chain(pk_c) {
            pks.extend(std::iter::repeat_n(a, n));
            msgs.extend(grp.iter().map(|l| l.1));
            win.extend((0..n).map(|i| i as u8)); // the copy of the group's i-th leg at window i (R0-1)
        }
        let c = try_enc_win(&pks, Some(&win), &msgs, &enc_group_seed(seed_enc, g));
        debug_assert_eq!(msgs.capacity(), cap);
        clear(&mut msgs);
        let Some(c) = c? else {
            return Ok(None);
        };
        out.v.extend_from_slice(&c.vs[..n]);
        out.e2.extend_from_slice(&c.e2[..n]);
        let a0 = n + (g == 0) as usize;
        if g == 0 {
            (out.v_f, out.e2_f) = (c.vs[n], c.e2[n]);
        }
        let c0 = a0 + pk_a.map_or(0, |_| n); // the auditor's copies, then the second auditor's
        out.v_a.extend_from_slice(&c.vs[a0..c0]);
        out.e2_a.extend_from_slice(&c.e2[a0..c0]);
        out.v_c.extend_from_slice(&c.vs[c0..]);
        out.e2_c.extend_from_slice(&c.e2[c0..]);
        out.groups.push(c);
    }
    Ok((m > 0).then_some(out))
}
