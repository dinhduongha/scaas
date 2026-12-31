//! The C core as the oracle (feature `c-oracle`, dev / test only): safe wrappers over libpqz as build.rs compiles it
//! (build.sh's flags), with this crate's types, so tests compare the two implementations call for call.
//!
//! The C core keeps its arena, sticky error and caches in globals, so every call takes one process-wide lock and runs
//! on a thread with a 16 MiB stack (the prover's frames exceed a test thread's 2 MiB), as `pqz-ffi::pqzl` does. The
//! core is initialised at the first call on an [`ARENA`] and kept until a call needs the room its caches hold; untouched pages stay unmapped. Setup failures (arena, `pqz_init`, thread) panic: the
//! oracle is test code and must never pass a failure off as a verdict.
use crate::{Enc, Error, Key, CT_BYTES, MAX_PROOF_AUD2, POLYVEC_BYTES, V_BYTES};
use std::boxed::Box;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;
use std::vec;
use std::vec::Vec;

extern "C" {
    fn pqz_init(arena: *mut u8, len: usize) -> i32;
    fn pqz_in_caps(x: *const u32) -> i32;
    fn pqz_max_proof(stmt: *const u8) -> usize;
    fn pqz_arena_peak_bytes() -> usize;
    fn pqz_arena_peak_reset();
    fn pqz_arena_used() -> usize;
    fn pqz_prove_arena_bytes(op: u8, stmt: *const u8, stmt_len: usize) -> u64;
    fn pqz_prove(
        op: u8,
        stmt: *const u8,
        stmt_len: usize,
        wit: *const u8,
        wit_len: usize,
        rnd32: *const u8,
        proof: *mut u8,
        proof_len: *mut usize,
    ) -> i32;
    fn pqz_verify(
        op: u8,
        stmt: *const u8,
        stmt_len: usize,
        proof: *const u8,
        proof_len: usize,
    ) -> i32;
    fn pqz_verify_fast(
        op: u8,
        stmt: *const u8,
        stmt_len: usize,
        proof: *const u8,
        proof_len: usize,
    ) -> i32;
    fn pqz_keygen(seed32: *const u8, pk: *mut u8, s: *mut i8, e: *mut i16, ctr: *mut u32) -> i32;
    fn pqz_enc_seed_win(
        pks: *const *const u8,
        npk: u32,
        win: *const u8,
        msgs: *const [u8; 16],
        seed_enc: *const u8,
        u: *mut u8,
        vs: *mut [u8; V_BYTES],
        r: *mut i8,
        e1: *mut i16,
        e2: *mut [i16; 16],
        ctr: *mut u32,
    ) -> i32;
    fn pqz_dec_win(s: *const i8, ct: *const u8, win: u32, m: *mut i64, noise: *mut i64) -> i32;
    fn pqz_keypair_from_secret(s: *const i8, e: *const i16, pk: *mut u8) -> i32;
    fn pqz_encrypt_win(
        pks: *const *const u8,
        npk: u32,
        win: *const u8,
        msgs: *const [u8; 16],
        r: *const i8,
        e1: *const i16,
        e2: *const [i16; 16],
        u: *mut u8,
        vs: *mut [u8; V_BYTES],
    ) -> i32;
    fn pqz_decrypt_raw_win(s: *const i8, u: *const u8, v: *const u8, win: u32, w: *mut i64) -> i32;
    fn pqz_enc_group_seed(seed_enc: *const u8, g: u32, out: *mut u8);
    fn pqz_enc_leg_seed(seed_enc: *const u8, to_ua: *const u8, pkt_hash: *const u8, out: *mut u8);
    fn pqz_ntt_fwd(c: *mut u64);
    fn pqz_ntt_inv(c: *mut u64);
    fn pqz_ntt_basemul(r: *mut u64, a: *const u64, b: *const u64);
    fn pqz_shim_polyvec_ops(input: *const i64, out: *mut u64, n: *mut usize) -> i32;
    fn pqz_shim_int_ops(input: *const u64, out: *mut u64, n: *mut usize) -> i32;
    fn pqz_shim_rng(seed: *const u8, dom: u64, lens: *const u32, nlens: usize, out: *mut u8)
        -> i32;
    fn pqz_shim_shake(
        which: u32,
        input: *const u8,
        alens: *const u32,
        na: usize,
        slens: *const u32,
        ns: usize,
        out: *mut u8,
    ) -> i32;
    fn pqz_shim_grandom(seed: *const u8, dom: u32, log2o: u32, n: u32, out: *mut i64) -> i32;
    fn pqz_shim_rej(
        bimodal: u32,
        seed: *const u8,
        dom: u64,
        z: *const i64,
        v: *const i64,
        n: u32,
        scm: *const u64,
        s2: *const u64,
        rej: *mut i32,
        next8: *mut u8,
    ) -> i32;
    fn pqz_shim_rej_limbs(
        bimodal: u32,
        seed: *const u8,
        dom: u64,
        z: *const u64,
        v: *const u64,
        n: u32,
        nl: u32,
        scm: *const u64,
        s2: *const u64,
        rej: *mut i32,
        next8: *mut u8,
    ) -> i32;
    fn pqz_shim_urandom(
        seed: *const u8,
        dom: u32,
        n: u32,
        nl: u32,
        m: *const u64,
        log2mod: u32,
        out: *mut u64,
        nout: *mut usize,
    ) -> i32;
    fn pqz_shim_urandom_bnd(
        seed: *const u8,
        dom: u32,
        n: u32,
        nl: u32,
        lo: *const u64,
        hi: *const u64,
        out: *mut u64,
        nout: *mut usize,
    ) -> i32;
    fn pqz_shim_autostable(seed: *const u8, dom: u32, bnd: i64, log2: u32, out: *mut u64) -> i32;
    fn pqz_shim_params(i: u32, out: *mut u64, n: *mut usize) -> i32;
    fn pqz_shim_ghint(i: u32, inp: *const i64, out: *mut u64) -> i32;
    fn pqz_shim_p2r(i: u32, inp: *const i64, out: *mut u64) -> i32;
    fn pqz_shim_chal(seed: *const u8, out: *mut i64) -> i32;
    #[cfg(feature = "test-hooks")]
    fn pqz_test_mutate(
        op: u8,
        proof: *const u8,
        len: usize,
        kind: u32,
        r1: u64,
        r2: u64,
        out: *mut u8,
        outlen: *mut usize,
    ) -> i32;
}

/// 3 GiB of capacity (reserved, touched only as used), as the C bench's `PQZ_ARENA_MB=3072`: R_TAX111 at n2816-kmax65536
/// with every relation loaded needs over 2 GiB (pqz-gate run 51457025413). Before the tax forms, for R_TXM M = 8: the C
/// prover's M = 8 arena peak is 937 MB at n2304-kmax4096 and 1,094 MB at n2560-kmax16384 (over 1 GiB: the arena's
/// fail-stop trap, SIGILL, in cheat_b1). R_TXM2 M = 8, A = 1 at n2048-kmax1024 (eight groups) does not fit: [`c_prove`]
/// refuses it, unless the test asks for a larger arena ([`c_arena`])
pub const ARENA: usize = 3 << 30;
pub const STACK: usize = 16 << 20;

/// The arena (capacity only: the C core owns the bytes, Rust never reads them; 16-byte aligned); `None` before the
/// first call.
static CORE: Mutex<Option<Vec<u128>>> = Mutex::new(None);

/// [`c_arena`]'s size
static ARENA_BYTES: AtomicUsize = AtomicUsize::new(ARENA);

/// The arena of the calls that follow is of `bytes`, on a core started again.
pub fn c_arena(bytes: usize) {
    let mut core = CORE.lock().unwrap_or_else(|e| e.into_inner());
    ARENA_BYTES.store(bytes, Relaxed);
    *core = None;
}

/// [`with_core_room`] for a call that needs little
fn with_core<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    with_core_room(0, f)
}

/// Runs `f` under the lock on a 16 MiB-stack thread with the core initialised and `room` bytes of its arena free: the core
/// keeps the keys and tables of every relation it ran, so it is started again where they are in the way.
// ponytail: one thread per call (scoped, so `f` may borrow); a persistent worker as pqz-ffi's if call overhead matters
fn with_core_room<T: Send>(room: usize, f: impl FnOnce() -> T + Send) -> T {
    let mut guard = CORE.lock().unwrap_or_else(|e| e.into_inner());
    let core: &mut Option<Vec<u128>> = &mut guard;
    std::thread::scope(|sc| {
        std::thread::Builder::new()
            .name("pqz-oracle".into())
            .stack_size(STACK)
            .spawn_scoped(sc, || {
                let bytes = ARENA_BYTES.load(Relaxed);
                // SAFETY: reads one global, under CORE's lock
                if core.is_some() && unsafe { pqz_arena_used() }.saturating_add(room) > bytes {
                    *core = None;
                }
                if core.is_none() {
                    let mut arena: Vec<u128> = Vec::new();
                    arena
                        .try_reserve_exact(bytes / 16)
                        .expect("c_oracle: arena");
                    // SAFETY: the arena lives in CORE until the core is started again here on another, before any other
                    // call; every libpqz call runs under CORE's lock
                    assert_eq!(
                        unsafe { pqz_init(arena.as_mut_ptr().cast(), bytes / 16 * 16) },
                        0,
                        "c_oracle: pqz_init"
                    );
                    *core = Some(arena);
                }
                f()
            })
            .expect("c_oracle: thread")
            .join()
            .expect("c_oracle: call panicked")
    })
}

/// `pqz_prove_arena_bytes`: the arena the C prover and the reference verifier need for the statement's relation (0: no such relation)
pub fn c_prove_arena(op: u8, stmt: &[u8]) -> usize {
    // SAFETY: a read-only buffer with its length; no arena and no global written
    let n = unsafe { pqz_prove_arena_bytes(op, stmt.as_ptr(), stmt.len()) };
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// The core's arena holds the C prover and the C reference verifier (`pqz_verify`) of this statement's relation; the
/// specialised verifier needs far less
pub fn c_fits(op: u8, stmt: &[u8]) -> bool {
    c_prove_arena(op, stmt) <= ARENA_BYTES.load(Relaxed)
}

/// The arena's peak in bytes over the calls since the last [`c_prove`] began, that one included
pub fn c_arena_peak() -> usize {
    // SAFETY: reads one global
    with_core(|| unsafe { pqz_arena_peak_bytes() })
}

/// A C return code as this crate's `Error` (`pqz_rt.h`).
fn rc(code: i32) -> Result<(), Error> {
    match code {
        0 => Ok(()),
        2 => Err(Error::Memory),
        3 => Err(Error::Input),
        4 => Err(Error::Reject),
        _ => Err(Error::Internal),
    }
}

/// `Err(Memory)` for a relation whose prover the arena does not hold ([`c_fits`]): the core would stop the process.
/// Every prove is held to the arena `pqz_prove_arena_bytes` names, one of ops 18 and 19, the ops its formula was fitted to, with
/// 5 % to spare. Here, under the core's lock: the global peak counts other tests' tables too.
pub fn c_prove(op: u8, stmt: &[u8], wit: &[u8], rnd32: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let room = c_prove_arena(op, stmt);
    if !c_fits(op, stmt) {
        return Err(Error::Memory);
    }
    let mut proof = vec![0u8; MAX_PROOF_AUD2];
    let mut len = proof.len();
    // SAFETY: every pointer / length pair describes a live buffer; proof has room for MAX_PROOF_AUD2 bytes, the longest
    let (code, used) = with_core_room(room, || unsafe {
        pqz_arena_peak_reset();
        let before = pqz_arena_used();
        let code = pqz_prove(
            op,
            stmt.as_ptr(),
            stmt.len(),
            wit.as_ptr(),
            wit.len(),
            rnd32.as_ptr(),
            proof.as_mut_ptr(),
            &mut len,
        );
        (code, pqz_arena_peak_bytes() - before)
    });
    let spare = if matches!(op, crate::OP_TRANSFER_AUD2 | crate::OP_TRANSFER_TAX_AUD2) {
        used / 20
    } else {
        0
    };
    assert!(
        room == 0 || used + spare <= room,
        "op {op}: the C prover used {used} B of the arena, computed {room} B"
    );
    rc(code)?;
    proof.truncate(len);
    Ok(proof)
}

/// Panics for a relation the arena does not hold ([`c_fits`]): no verdict, and not the core's trap.
pub fn c_verify(op: u8, stmt: &[u8], proof: &[u8]) -> bool {
    assert!(c_fits(op, stmt), "op {op}: the arena does not hold it");
    // SAFETY: read-only buffers with their lengths
    with_core_room(c_prove_arena(op, stmt), || unsafe {
        pqz_verify(op, stmt.as_ptr(), stmt.len(), proof.as_ptr(), proof.len())
    }) == 1
}

pub fn c_verify_fast(op: u8, stmt: &[u8], proof: &[u8]) -> bool {
    // SAFETY: read-only buffers with their lengths
    with_core(|| unsafe {
        pqz_verify_fast(op, stmt.as_ptr(), stmt.len(), proof.as_ptr(), proof.len())
    }) == 1
}

pub fn c_keygen(seed32: &[u8; 32]) -> Result<Key, Error> {
    let mut k = Key {
        pk: Box::new([0; POLYVEC_BYTES]),
        s: Box::new([0; crate::N]),
        e: Box::new([0; crate::N]),
        ctr: 0,
    };
    // SAFETY: fixed-size outputs of the sizes pqz.h declares
    rc(with_core(|| unsafe {
        pqz_keygen(
            seed32.as_ptr(),
            k.pk.as_mut_ptr(),
            k.s.as_mut_ptr(),
            k.e.as_mut_ptr(),
            &mut k.ctr,
        )
    }))?;
    Ok(k)
}

/// `Err(Input)` if `msgs` and `pks` differ in length (the C ABI takes one count for both).
pub fn c_enc_seed(
    pks: &[&[u8; POLYVEC_BYTES]],
    msgs: &[[u8; 16]],
    seed_enc: &[u8; 32],
) -> Result<Enc, Error> {
    c_enc_seed_win(pks, None, msgs, seed_enc)
}

/// `pqz_enc_seed_win` (`win` None: NULL, every recipient at window 0)
pub fn c_enc_seed_win(
    pks: &[&[u8; POLYVEC_BYTES]],
    win: Option<&[u8]>,
    msgs: &[[u8; 16]],
    seed_enc: &[u8; 32],
) -> Result<Enc, Error> {
    let n = pks.len();
    let npk = u32::try_from(n).map_err(|_| Error::Input)?;
    if msgs.len() != n || win.is_some_and(|w| w.len() != n) {
        return Err(Error::Input);
    }
    let wp = win.map_or(0, |w| w.as_ptr() as usize);
    let mut c = Enc {
        u: Box::new([0; POLYVEC_BYTES]),
        vs: vec![[0; V_BYTES]; n],
        r: Box::new([0; crate::N]),
        e1: Box::new([0; crate::N]),
        e2: vec![[0; 16]; n],
        ctr: 0,
    };
    let ptrs: Vec<usize> = pks.iter().map(|p| p.as_ptr() as usize).collect(); // usize: Send across the thread
                                                                              // SAFETY: n public keys of POLYVEC_BYTES, n messages, n outputs each in vs / e2
    rc(with_core(|| unsafe {
        pqz_enc_seed_win(
            ptrs.as_ptr().cast(),
            npk,
            wp as *const u8,
            msgs.as_ptr(),
            seed_enc.as_ptr(),
            c.u.as_mut_ptr(),
            c.vs.as_mut_ptr(),
            c.r.as_mut_ptr(),
            c.e1.as_mut_ptr(),
            c.e2.as_mut_ptr(),
            &mut c.ctr,
        )
    }))?;
    Ok(c)
}

pub fn c_dec(s: &[i8; crate::N], ct: &[u8; CT_BYTES]) -> Result<([i64; 16], [i64; 16]), Error> {
    c_dec_win(s, ct, 0)
}

pub fn c_dec_win(
    s: &[i8; crate::N],
    ct: &[u8; CT_BYTES],
    win: u32,
) -> Result<([i64; 16], [i64; 16]), Error> {
    let (mut m, mut noise) = ([0i64; 16], [0i64; 16]);
    // SAFETY: fixed-size inputs and outputs of the sizes pqz.h declares
    rc(with_core(|| unsafe {
        pqz_dec_win(
            s.as_ptr(),
            ct.as_ptr(),
            win,
            m.as_mut_ptr(),
            noise.as_mut_ptr(),
        )
    }))?;
    Ok((m, noise))
}

pub fn c_keypair_from_secret(
    s: &[i8; crate::N],
    e: &[i16; crate::N],
) -> Result<Box<[u8; POLYVEC_BYTES]>, Error> {
    let mut pk = Box::new([0u8; POLYVEC_BYTES]);
    // SAFETY: fixed-size inputs and output of the sizes pqz.h declares
    rc(with_core(|| unsafe {
        pqz_keypair_from_secret(s.as_ptr(), e.as_ptr(), pk.as_mut_ptr())
    }))?;
    Ok(pk)
}

/// `pqz_encrypt`'s outputs: u and one v per recipient
pub type UVs = (Box<[u8; POLYVEC_BYTES]>, Vec<[u8; V_BYTES]>);

/// `pqz_encrypt` -> (u, vs); `Err(Input)` if `msgs` / `e2` and `pks` differ in length (one count in the C ABI).
pub fn c_encrypt(
    pks: &[&[u8; POLYVEC_BYTES]],
    msgs: &[[u8; 16]],
    r: &[i8; crate::N],
    e1: &[i16; crate::N],
    e2: &[[i16; 16]],
) -> Result<UVs, Error> {
    c_encrypt_win(pks, None, msgs, r, e1, e2)
}

/// `pqz_encrypt_win` (`win` None: NULL)
pub fn c_encrypt_win(
    pks: &[&[u8; POLYVEC_BYTES]],
    win: Option<&[u8]>,
    msgs: &[[u8; 16]],
    r: &[i8; crate::N],
    e1: &[i16; crate::N],
    e2: &[[i16; 16]],
) -> Result<UVs, Error> {
    let n = pks.len();
    let npk = u32::try_from(n).map_err(|_| Error::Input)?;
    if msgs.len() != n || e2.len() != n || win.is_some_and(|w| w.len() != n) {
        return Err(Error::Input);
    }
    let wp = win.map_or(0, |w| w.as_ptr() as usize);
    let (mut u, mut vs) = (Box::new([0u8; POLYVEC_BYTES]), vec![[0u8; V_BYTES]; n]);
    let ptrs: Vec<usize> = pks.iter().map(|p| p.as_ptr() as usize).collect(); // usize: Send across the thread
                                                                              // SAFETY: n public keys of POLYVEC_BYTES, n messages / e2 vectors / vs outputs, fixed-size r, e1, u
    rc(with_core(|| unsafe {
        pqz_encrypt_win(
            ptrs.as_ptr().cast(),
            npk,
            wp as *const u8,
            msgs.as_ptr(),
            r.as_ptr(),
            e1.as_ptr(),
            e2.as_ptr(),
            u.as_mut_ptr(),
            vs.as_mut_ptr(),
        )
    }))?;
    Ok((u, vs))
}

pub fn c_decrypt_raw(
    s: &[i8; crate::N],
    u: &[u8; POLYVEC_BYTES],
    v: &[u8; V_BYTES],
) -> Result<[i64; 16], Error> {
    c_decrypt_raw_win(s, u, v, 0)
}

pub fn c_decrypt_raw_win(
    s: &[i8; crate::N],
    u: &[u8; POLYVEC_BYTES],
    v: &[u8; V_BYTES],
    win: u32,
) -> Result<[i64; 16], Error> {
    let mut w = [0i64; 16];
    // SAFETY: fixed-size inputs and output of the sizes pqz.h declares
    rc(with_core(|| unsafe {
        pqz_decrypt_raw_win(s.as_ptr(), u.as_ptr(), v.as_ptr(), win, w.as_mut_ptr())
    }))?;
    Ok(w)
}

pub fn c_enc_group_seed(seed_enc: &[u8; 32], g: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    // SAFETY: 32-byte input and output
    with_core(|| unsafe { pqz_enc_group_seed(seed_enc.as_ptr(), g, out.as_mut_ptr()) });
    out
}

pub fn c_enc_leg_seed(seed_enc: &[u8; 32], to_ua: &[u8; 32], pkt_hash: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    // SAFETY: three 32-byte inputs and a 32-byte output
    with_core(|| unsafe {
        pqz_enc_leg_seed(
            seed_enc.as_ptr(),
            to_ua.as_ptr(),
            pkt_hash.as_ptr(),
            out.as_mut_ptr(),
        )
    });
    out
}

/// `pqz_max_proof`: the proof limit of a statement of `rel::PREFIX_BYTES` bytes or more
pub fn c_max_proof(stmt: &[u8]) -> usize {
    assert!(stmt.len() >= crate::PREFIX_BYTES);
    // SAFETY: the prefix is there; read only, no state
    unsafe { pqz_max_proof(stmt.as_ptr()) }
}

/// `pqz_in_caps`: whether a debit of these sizes is inside the C core's capacities (`rel::in_caps`' order)
pub fn c_in_caps(x: &[u32; 7]) -> bool {
    // SAFETY: seven words, read only, no state
    unsafe { pqz_in_caps(x.as_ptr()) == 1 }
}

/// `pqz_test_mutate` (C built with PQZ_TEST_HOOKS): `Some` (C returns 1) the mutated proof, `None` (0) if the proof
/// does not decode or the result does not re-encode. The hook clears the sticky error itself and returns only 1 or 0,
/// so there is no error to report; any other return value is a broken contract and panics.
#[cfg(feature = "test-hooks")]
pub fn c_test_mutate(rel: u8, proof: &[u8], kind: u32, r1: u64, r2: u64) -> Option<Vec<u8>> {
    let mut out = vec![0u8; 2 * MAX_PROOF_AUD2]; // the hook's own buffer size
    let mut n = out.len();
    // SAFETY: proof with its length; out has room for 2 * MAX_PROOF_AUD2 bytes
    let ok = with_core(|| unsafe {
        pqz_test_mutate(
            rel,
            proof.as_ptr(),
            proof.len(),
            kind,
            r1,
            r2,
            out.as_mut_ptr(),
            &mut n,
        )
    });
    match ok {
        1 => {
            assert!(n <= out.len(), "c_test_mutate: length {n}");
            out.truncate(n);
            Some(out)
        }
        0 => None,
        r => panic!("c_test_mutate: pqz_test_mutate returned {r}"),
    }
}

/// `pqz_shim_ghint`: relation i's (`c_params` order) `poly_dcompress_use_ghint (y, r)` and
/// `poly_dcompress_make_ghint (z, r)` on `inp` = y, z, r (64 coefficients each), as `testkit::ghint` dumps them;
/// `None` past the last relation.
pub fn c_ghint(i: u32, inp: &[i64; 192]) -> Option<Vec<u64>> {
    let mut out = vec![0u64; 2 * 66];
    // SAFETY: 192 input words, 132 output words, as the shim reads / writes
    let r = with_core(|| unsafe { pqz_shim_ghint(i, inp.as_ptr(), out.as_mut_ptr()) });
    match r {
        0 => Some(out),
        -1 => None,
        r => panic!("c_ghint: rc {r}"),
    }
}

/// `pqz_shim_p2r`: relation i's Power2Round of `inp` (r1, then the changed input), as `testkit::p2r`; `None` past the
/// last relation
pub fn c_p2r(i: u32, inp: &[i64; 64]) -> Option<Vec<u64>> {
    let mut out = vec![0u64; 2 * 66];
    // SAFETY: 64 input words, 132 output words, as the shim reads / writes
    let r = with_core(|| unsafe { pqz_shim_p2r(i, inp.as_ptr(), out.as_mut_ptr()) });
    match r {
        0 => Some(out),
        -1 => None,
        r => panic!("c_p2r: rc {r}"),
    }
}

/// `pqz_shim_chal`: the C core's final challenge of `seed` (`poly_urandom_challenge`, omega 8, eta 140) and its dom-0
/// autostable sample, as `testkit::chal`; `None` if no sample passed
pub fn c_chal(seed: &[u8; 32]) -> Option<([i64; 64], [i64; 64])> {
    let mut out = [0i64; 128];
    // SAFETY: a 32-byte seed, 128 output words, as the shim reads / writes
    let r = with_core(|| unsafe { pqz_shim_chal(seed.as_ptr(), out.as_mut_ptr()) });
    match r {
        0 => Some((out[..64].try_into().unwrap(), out[64..].try_into().unwrap())),
        1 => None,
        r => panic!("c_chal: rc {r}"),
    }
}

/// `pqz_ntt_fwd` (no core state: called directly)
pub fn c_ntt_fwd(c: &mut [u64; 64]) {
    // SAFETY: 64 words, as the C function takes
    unsafe { pqz_ntt_fwd(c.as_mut_ptr()) }
}

/// `pqz_shim_params`: relation `i`'s parameters as the C compiler reads the generated header (`testkit::params_words`'
/// layout); `None` past the last relation. Static data: no core state, no lock.
pub fn c_params(i: u32) -> Option<Vec<u64>> {
    let mut out = vec![0u64; 4096];
    let mut n = 0usize;
    // SAFETY: out has room for 4,096 words (a relation needs about 1,000)
    if unsafe { pqz_shim_params(i, out.as_mut_ptr(), &mut n) } != 0 {
        return None;
    }
    out.truncate(n);
    Some(out)
}

/// `pqz_ntt_inv`
pub fn c_ntt_inv(c: &mut [u64; 64]) {
    // SAFETY: 64 words
    unsafe { pqz_ntt_inv(c.as_mut_ptr()) }
}

/// `pqz_ntt_basemul`
pub fn c_ntt_basemul(a: &[u64; 64], b: &[u64; 64]) -> [u64; 64] {
    let mut r = [0u64; 64];
    // SAFETY: three 64-word buffers (the C function allows aliasing; these do not)
    unsafe { pqz_ntt_basemul(r.as_mut_ptr(), a.as_ptr(), b.as_ptr()) };
    r
}

/// `pqz_shim_polyvec_ops` (tests/oracle_shim.c), the C half of `testkit::polyvec_ops`
pub fn c_polyvec_ops(input: &[i64]) -> Result<Vec<u64>, Error> {
    assert_eq!(input.len(), crate::testkit::OPS_IN);
    let mut out = vec![0u64; 1 << 16]; // ~ 140 polys of 66 words
    let mut n = 0usize;
    // SAFETY: input has OPS_IN words; out has room for every word the shim writes
    rc(with_core(|| unsafe {
        pqz_shim_polyvec_ops(input.as_ptr(), out.as_mut_ptr(), &mut n)
    }))?;
    out.truncate(n);
    Ok(out)
}

/// `pqz_shim_int_ops` (tests/oracle_shim.c), the C half of `testkit::int_ops`
pub fn c_int_ops(input: &[u64; crate::testkit::INT_OPS_IN]) -> Result<Vec<u64>, Error> {
    let mut out = vec![0u64; 1024];
    let mut n = 0usize;
    // SAFETY: input has INT_OPS_IN words; out has room for every word the shim writes (~ 150)
    rc(with_core(|| unsafe {
        pqz_shim_int_ops(input.as_ptr(), out.as_mut_ptr(), &mut n)
    }))?;
    out.truncate(n);
    Ok(out)
}

/// `pqz_shim_rng` (tests/oracle_shim.c), the C half of `testkit::rand_rng`; every length > 0 (else C's assert)
pub fn c_rng(seed: &[u8; 32], dom: u64, lens: &[u32]) -> Result<Vec<u8>, Error> {
    let mut out = vec![0u8; lens.iter().map(|&l| l as usize).sum()];
    // SAFETY: out has room for the sum of lens
    rc(with_core(|| unsafe {
        pqz_shim_rng(
            seed.as_ptr(),
            dom,
            lens.as_ptr(),
            lens.len(),
            out.as_mut_ptr(),
        )
    }))?;
    Ok(out)
}

/// `pqz_shim_shake`, the C half of `testkit::rand_shake`; `alens` sum to `input.len()`
pub fn c_shake(which: u32, input: &[u8], alens: &[u32], slens: &[u32]) -> Result<Vec<u8>, Error> {
    assert_eq!(
        alens.iter().map(|&l| l as usize).sum::<usize>(),
        input.len()
    );
    let mut out = vec![0u8; slens.iter().map(|&l| l as usize).sum()];
    // SAFETY: input holds the sum of alens, out the sum of slens
    rc(with_core(|| unsafe {
        pqz_shim_shake(
            which,
            input.as_ptr(),
            alens.as_ptr(),
            alens.len(),
            slens.as_ptr(),
            slens.len(),
            out.as_mut_ptr(),
        )
    }))?;
    Ok(out)
}

/// `pqz_shim_grandom`, the C half of `testkit::rand_grandom` (n >= 1)
pub fn c_grandom(seed: &[u8; 32], dom: u32, log2o: u32, n: u32) -> Result<Vec<i64>, Error> {
    assert!(n >= 1);
    let mut out = vec![0i64; n as usize + 128];
    // SAFETY: out has room for n + 128 values
    rc(with_core(|| unsafe {
        pqz_shim_grandom(seed.as_ptr(), dom, log2o, n, out.as_mut_ptr())
    }))?;
    Ok(out)
}

/// `pqz_shim_rej`, the C half of `testkit::rand_rej`: (reject, the next 8 stream bytes)
pub fn c_rej(
    bimodal: bool,
    seed: &[u8; 32],
    dom: u64,
    z: &[i64],
    v: &[i64],
    scm: &[u64; 3],
    s2: &[u64; 2],
) -> Result<(bool, [u8; 8]), Error> {
    assert!(!z.is_empty() && z.len() == v.len());
    let (mut rej, mut next8) = (0i32, [0u8; 8]);
    // SAFETY: z and v hold n values, scm 3 and s2 2 limbs; rej and next8 are outputs of their sizes
    rc(with_core(|| unsafe {
        pqz_shim_rej(
            bimodal as u32,
            seed.as_ptr(),
            dom,
            z.as_ptr(),
            v.as_ptr(),
            z.len() as u32,
            scm.as_ptr(),
            s2.as_ptr(),
            &mut rej,
            next8.as_mut_ptr(),
        )
    }))?;
    Ok((rej != 0, next8))
}

/// `pqz_shim_rej_limbs`, the C half of `testkit::rand_rej_limbs`: `z`, `v` hold n elements of `nl` limbs then the sign
#[allow(clippy::too_many_arguments)]
pub fn c_rej_limbs(
    bimodal: bool,
    seed: &[u8; 32],
    dom: u64,
    z: &[u64],
    v: &[u64],
    nl: u32,
    scm: &[u64; 3],
    s2: &[u64; 2],
) -> Result<(bool, [u8; 8]), Error> {
    let w = nl as usize + 1;
    assert!(nl >= 1 && !z.is_empty() && z.len() == v.len() && z.len().is_multiple_of(w));
    let (mut rej, mut next8) = (0i32, [0u8; 8]);
    // SAFETY: z and v hold n (nl + 1) words, scm 3 and s2 2 limbs; rej and next8 are outputs of their sizes
    rc(with_core(|| unsafe {
        pqz_shim_rej_limbs(
            bimodal as u32,
            seed.as_ptr(),
            dom,
            z.as_ptr(),
            v.as_ptr(),
            (z.len() / w) as u32,
            nl,
            scm.as_ptr(),
            s2.as_ptr(),
            &mut rej,
            next8.as_mut_ptr(),
        )
    }))?;
    Ok((rej != 0, next8))
}

/// `pqz_shim_urandom`, the C half of `testkit::rand_urandom` (`m`: 3 limbs, sign, nlimbs 1..=3)
pub fn c_urandom(
    seed: &[u8; 32],
    dom: u32,
    n: u32,
    nl: u32,
    m: &[u64; 5],
    log2mod: u32,
) -> Result<Vec<u64>, Error> {
    assert!(n >= 1 && (1..=3).contains(&nl) && (1..=3).contains(&m[4]));
    let mut out = vec![0u64; n as usize * 4 + 256];
    let mut len = 0usize;
    // SAFETY: m has 5 words; out has room for n (nl + 1) + 256 words
    rc(with_core(|| unsafe {
        pqz_shim_urandom(
            seed.as_ptr(),
            dom,
            n,
            nl,
            m.as_ptr(),
            log2mod,
            out.as_mut_ptr(),
            &mut len,
        )
    }))?;
    out.truncate(len);
    Ok(out)
}

/// `pqz_shim_urandom_bnd`, the C half of `testkit::rand_urandom_bnd` (`lo`, `hi` as `m` of [`c_urandom`])
pub fn c_urandom_bnd(
    seed: &[u8; 32],
    dom: u32,
    n: u32,
    nl: u32,
    lo: &[u64; 5],
    hi: &[u64; 5],
) -> Result<Vec<u64>, Error> {
    assert!(
        n >= 1 && (1..=3).contains(&nl) && (1..=3).contains(&lo[4]) && (1..=3).contains(&hi[4])
    );
    let mut out = vec![0u64; n as usize * 4 + 128];
    let mut len = 0usize;
    // SAFETY: lo and hi have 5 words; out has room for n (nl + 1) + 128 words
    rc(with_core(|| unsafe {
        pqz_shim_urandom_bnd(
            seed.as_ptr(),
            dom,
            n,
            nl,
            lo.as_ptr(),
            hi.as_ptr(),
            out.as_mut_ptr(),
            &mut len,
        )
    }))?;
    out.truncate(len);
    Ok(out)
}

/// `pqz_shim_autostable`, the C half of `testkit::rand_autostable`
pub fn c_autostable(seed: &[u8; 32], dom: u32, bnd: i64, log2: u32) -> Result<Vec<u64>, Error> {
    let mut out = vec![0u64; 64];
    // SAFETY: out has room for 64 words
    rc(with_core(|| unsafe {
        pqz_shim_autostable(seed.as_ptr(), dom, bnd, log2, out.as_mut_ptr())
    }))?;
    Ok(out)
}
