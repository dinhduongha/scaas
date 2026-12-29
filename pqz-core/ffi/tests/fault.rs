//! Node faults (controller 2026-10-14): injected through the test hooks, in a process of their own (they disturb
//! every other PQZL call). An unavailable worker (both backends) and arena exhaustion (the C backend) give
//! `Err(NodeFault)` / status 4 with `out` untouched, never …00; after the fault is gone the same inputs verify again.
//! The Rust backend (review round 2, the port's deferred minors): a counting allocator (this test binary's) denies the
//! `Ctx` allocation and, end to end through the precompile, the core's cache allocations (`Error::Memory`): status 4;
//! the panic path (hook `TEST_PANIC`): `…00`, status 3, the `Ctx` dropped and rebuilt. PQZH (hook `pqzh::TEST_PANIC`):
//! a panic in the Ligero verifier is `…00` with status 3 too.
use std::sync::atomic::Ordering::Relaxed;

use pqz_ffi::*;

/// the middle of the set's graceful band (status 4, then a fresh core verifies R_REG), probed per set at even sizes in
/// the R0 review fix round (`runs/r01a-fix-c-arena-probe.txt`; the first probe, `runs/ffi1d-arena-probe.txt`, was the
/// n2048-kmax1024 core before the R0 fix): graceful at n2048 16–20, n2304 18–24, n2560 20–28, n2816 22–28 MiB. Below
/// the band the exhaustion is inside LaZer's key generation (a trap, SIGILL; n2816 at 20 MiB: R_REG does not fit the
/// fresh core); above it n2048 traps again at 22 MiB and R_TX verifies from 24 MiB, n2304 from 26, n2560 / n2816 from 30
/// MiB. The odd sizes 21 (n2304) and 25 (n2816) were not probe points; the test runs pass at them.
#[cfg(not(feature = "pqzl-rust"))]
const ARENA_MIB: usize = match stmt::N {
    2048 => 18,
    2304 => 21,
    2560 => 24,
    2816 => 25,
    _ => panic!("no probed fault arena for this set"),
};

#[test]
fn node_faults_are_status_4() {
    let c = fixture::cases(&PQZL_ID)
        .unwrap()
        .into_iter()
        .find(|c| c.form == stmt::Form::Transfer)
        .unwrap();
    let proof = prove(c.op(), &c.stmt, &c.wit, &[7; 32]).unwrap();
    let input = stmt::input(c.op(), &c.stmt, &proof);
    // PQZH: in the builds of the sets with PQZH (n2048-kmax1024, n2304-kmax4096, n2560-kmax16384; not n2816-kmax65536)
    let pqzh_input = PQZH.then(|| {
        let h = fixture::cases(&PQZH_ID)
            .unwrap()
            .into_iter()
            .find(|c| c.form == stmt::Form::Register)
            .unwrap();
        stmt::input(
            h.op(),
            &h.stmt,
            &prove(h.op(), &h.stmt, &h.wit, &[7; 32]).unwrap(),
        )
    });
    assert_eq!(precompile(&input), Ok(VALID));

    #[cfg(not(feature = "pqzl-rust"))]
    arena_exhaustion(&input, c.op(), &c.stmt, &proof);
    #[cfg(feature = "pqzl-rust")]
    rust_core_faults(&input);

    // worker unavailable: verify and the (uncached) self-test
    pqzl::TEST_FAIL_WORKER.store(true, Relaxed);
    assert_eq!(precompile(&input), Err(Error::NodeFault));
    assert_eq!(c_abi(&input), (PQZ_FFI_NODE_FAULT, [0xEE; 32]));
    assert_eq!(precompile(&[6, 0, 0, 0, 0]), Err(Error::NodeFault));
    assert_eq!(c_abi(&[6, 0, 0, 0, 0]), (PQZ_FFI_NODE_FAULT, [0xEE; 32]));
    assert!(pqzl::keygen(&[1; 32]).is_none());
    assert_eq!(
        prove(c.op(), &c.stmt, &c.wit, &[7; 32]),
        Err(ProveError::Pqzl(-1))
    );
    // PQZH needs no core
    if let Some(i) = &pqzh_input {
        assert_eq!(precompile(i), Ok(VALID));
    }
    pqzl::TEST_FAIL_WORKER.store(false, Relaxed);
    assert_eq!(precompile(&input), Ok(VALID));
    // a panic inside the Ligero verifier reaches the precompile's catch: …00 with status 3, as PQZL's (review 3w
    // u3-2: Ligero's own catch made it status 0); then the same input VALID
    #[cfg(feature = "pqzh")]
    if let Some(i) = &pqzh_input {
        pqzh::TEST_PANIC.store(true, Relaxed);
        assert_eq!(precompile(i), Ok(INVALID), "panic in the Ligero verifier");
        assert_eq!(
            c_abi(i),
            (PQZ_FFI_INTERNAL, INVALID),
            "panic in the Ligero verifier: status 3"
        );
        pqzh::TEST_PANIC.store(false, Relaxed);
        assert_eq!(c_abi(i), (PQZ_FFI_OK, VALID), "after the Ligero panic");
    }
    holder_check_faults();
    seal_leg_faults();
    sender_enc_faults();
    keygen_faults();
    #[cfg(feature = "hazmat")]
    dec_faults();
    let st = precompile(&[6, 0, 0, 0, 0]).unwrap();
    assert_eq!(st, selftest::report().unwrap().hash);
    eprintln!(
        "node faults: {}worker failure → status 4, out untouched; recovered",
        if cfg!(feature = "pqzl-rust") {
            "Ctx and core allocation failures and "
        } else {
            "arena exhaustion and "
        }
    );
}

/// The holder check (K3-0007) under a node fault (early audit 2026-12-02, PQH-1): a check that did not run is an error,
/// never the skip outcome a wallet may mark. Positive control: the same credit accepted with the hook off; negative
/// control: one flipped byte of `u` is still a skip (with the hook on too: it fails at the opening, before the core).
fn holder_check_faults() {
    use pqz_ffi::opening::{self as op, Credit, Party, Role};
    let k = |s: u8| pqzl::keygen(&[s; 32]).expect("keygen").pk.clone();
    let (pk_f, pk_t, pk_a) = (k(1), k(2), k(3));
    let (to, aud, chain, token) = ([0x11u8; 32], [0xA0u8; 32], [0xC1u8; 32], [0x70u8; 20]);
    let seed_t = op::open_kem_seed(&[0x42; 64], &to, &chain, None, 0);
    let seed_a = op::open_kem_seed(&[0x43; 64], &aud, &chain, None, 0);
    let (kem_t, kem_a) = (op::open_kem_pk(&seed_t), op::open_kem_pk(&seed_a));
    let d = [5u8; 16];
    let s = op::enc_split(&pk_f, [1; 16], &to, &pk_t, d, Some(&pk_a), &[9; 32])
        .expect("no fault")
        .expect("enc_split");
    let (v_t, v_a) = (s.leg.vs[0], s.leg.vs[1]);
    let c0 = Credit {
        chain_uid: &chain,
        token: &token,
        u: &s.leg.u,
        to: Party {
            ua: &to,
            key_version: 0,
            pk: &pk_t,
            kem_pk: &kem_t,
            v: &v_t,
            opening: &[],
        },
        auditor: Some(Party {
            ua: &aud,
            key_version: 0,
            pk: &pk_a,
            kem_pk: &kem_a,
            v: &v_a,
            opening: &[],
        }),
    };
    let a0 = c0.auditor.expect("auditor");
    let o_t = op::seal(Role::Recipient, &c0, &c0.to, &s.seed_leg).expect("seal O_t");
    let o_a = op::seal(Role::Auditor, &c0, &a0, &s.seed_leg).expect("seal O_a");
    let c = Credit {
        to: Party {
            opening: &o_t,
            ..c0.to
        },
        auditor: Some(Party {
            opening: &o_a,
            ..a0
        }),
        ..c0
    };
    let mut u2 = s.leg.u.clone();
    u2[pqzl::PK_BYTES - 1] ^= 1; // a packed bit: in the openings' AAD, so the opening fails before the core
    let flipped = Credit { u: &u2, ..c };
    let run = || {
        (
            op::check_recipient(&seed_t, &c),
            op::check_auditor(&seed_a, &c),
            op::check_recipient(&seed_t, &flipped),
        )
    };
    let read = (Ok(Some(d)), Ok(op::AuditorOutcome::Read(d)), Ok(None));
    assert_eq!(run(), read, "hook off: accepted, read; flipped u: skip");
    pqzl::TEST_FAIL_WORKER.store(true, Relaxed);
    let r = run();
    pqzl::TEST_FAIL_WORKER.store(false, Relaxed);
    assert_eq!(
        r.0,
        Err(NodeFault),
        "PQH-1: a worker fault is not the skip outcome"
    );
    assert_eq!(
        r.1,
        Err(NodeFault),
        "PQH-1: a worker fault is not the auditor's unreadable"
    );
    assert_eq!(
        r.2,
        Ok(None),
        "flipped u: the opening fails before the core, still a skip"
    );
    assert_eq!(run(), read, "after the fault");
    // the auditor's read of a sink credit (P-6): the same leg with no recipient opening; a fault is no answer
    let zero = vec![0u8; op::OPENING];
    let sink = Credit {
        to: Party {
            opening: &zero,
            ..c.to
        },
        ..c
    };
    assert_eq!(
        op::check_auditor_sink(&seed_a, &sink),
        Ok(Some(d)),
        "sink: read"
    );
    pqzl::TEST_FAIL_WORKER.store(true, Relaxed);
    let r = op::check_auditor_sink(&seed_a, &sink);
    pqzl::TEST_FAIL_WORKER.store(false, Relaxed);
    assert_eq!(r, Err(NodeFault), "sink: a worker fault is not unreadable");
    // the Rust core's own Error::Memory inside Enc (its i16 noise box, 2N bytes, denied): Err(NodeFault) too, not a skip
    #[cfg(feature = "pqzl-rust")]
    {
        deny::SIZE.store(2 * pqzl::N, Relaxed);
        let d0 = deny::DENIED.load(Relaxed);
        let r = run();
        deny::SIZE.store(0, Relaxed);
        assert!(deny::DENIED.load(Relaxed) > d0);
        assert_eq!(
            (r.0, r.1),
            (Err(NodeFault), Err(NodeFault)),
            "PQH-1: Error::Memory in Enc"
        );
        assert_eq!(run(), read, "after the denial");
    }
    eprintln!("holder check: a worker fault → Err(NodeFault) (recipient and auditor), never skip / unreadable");
}

/// The sender's seal of an opening under a node fault (controller 2026-12-23, as Codex T4-2): `NodeFault`, never `Refused`,
/// and the seed stays free for another credit. Controls: a seed that does not give the credit's `u` is `Refused`; the same
/// call seals once the fault is gone, and the seed is then taken.
fn seal_leg_faults() {
    use pqz_ffi::opening::{self as op, Credit, Party, Role, SealError, Sealer};
    let k = |s: u8| pqzl::keygen(&[s; 32]).expect("keygen").pk.clone();
    let (pk_f, pk_t) = (k(1), k(2));
    let (to, seed) = ([0x11u8; 32], [9u8; 32]);
    let own = pqzl::enc(&[&pk_f], &[[1; 16]], &seed).expect("the sender's part");
    let leg_seed = op::leg_seed(&seed, &to, &pk_t);
    let leg = pqzl::enc(&[&pk_t], &[[5; 16]], &leg_seed).expect("the leg");
    let c = Credit {
        chain_uid: &[0xC1; 32],
        token: &[0x70; 20],
        u: &leg.u,
        to: Party {
            ua: &to,
            key_version: 0,
            pk: &pk_t,
            kem_pk: &op::open_kem_pk(&[0x61; 96]),
            v: &leg.vs[0],
            opening: &[],
        },
        auditor: None,
    };
    let other_v = [3u8; 128]; // another new balance: another credit under the seed
    let seal = |s: &mut Sealer, seed: &[u8; 32], v: &[u8; 128]| {
        s.seal_leg(seed, Role::Recipient, &c, &own.u, v).map(drop)
    };
    let mut s = Sealer::new();
    let r = seal(&mut s, &[8; 32], &own.vs[0]);
    assert_eq!(r, Err(SealError::Refused), "control: another seed's u");
    pqzl::TEST_FAIL_WORKER.store(true, Relaxed);
    let r = seal(&mut s, &seed, &own.vs[0]);
    pqzl::TEST_FAIL_WORKER.store(false, Relaxed);
    assert_eq!(r, Err(SealError::NodeFault), "seal_leg: no worker");
    assert_eq!(
        seal(&mut s, &seed, &other_v),
        Ok(()),
        "the seed stayed free"
    );
    let r = seal(&mut s, &seed, &own.vs[0]);
    assert_eq!(r, Err(SealError::SeedReused), "control: now it is taken");
    #[cfg(feature = "pqzl-rust")]
    {
        let mut s = Sealer::new();
        deny::SIZE.store(2 * pqzl::N, Relaxed);
        let r = seal(&mut s, &seed, &own.vs[0]);
        deny::SIZE.store(0, Relaxed);
        assert_eq!(r, Err(SealError::NodeFault), "seal_leg: Error::Memory");
        assert_eq!(seal(&mut s, &seed, &own.vs[0]), Ok(()), "after the denial");
    }
}

/// `enc_split` and `enc_multi` under a node fault: `Err(NodeFault)`, never the `Ok(None)` two equal keys get, worker or not.
/// The Rust backend also faults at each later encryption of one call: every 2N-byte block denied in turn.
fn sender_enc_faults() {
    use pqz_ffi::opening::enc_split;
    // two groups with the auditor on: s + 1 legs
    let n = stmt::legs_per_group(true) + 1;
    let k: Vec<_> = (1..=n as u8 + 2)
        .map(|s| pqzl::keygen(&[s; 32]).expect("keygen").pk.clone())
        .collect();
    let aud = &*k[n + 1];
    let (to, d, seed) = ([0x11u8; 32], [5u8; 16], [9u8; 32]);
    let split =
        |t: usize| enc_split(&k[0], [1; 16], &to, &k[t], d, Some(aud), &seed).map(|s| s.is_some());
    let multi = |first: usize| {
        let legs: Vec<_> = (0..n)
            .map(|j| (&*k[if j == 0 { first } else { 1 + j }], d))
            .collect();
        pqzl::enc_multi(&k[0], [1; 16], &legs, Some(aud), &seed).map(|c| c.is_some())
    };
    let calls: [(&str, &dyn Fn(usize) -> Result<bool, NodeFault>); 2] =
        [("enc_split", &split), ("enc_multi", &multi)];
    for (what, f) in calls {
        assert_eq!((f(1), f(0)), (Ok(true), Ok(false)), "{what}: controls");
        pqzl::TEST_FAIL_WORKER.store(true, Relaxed);
        let r = (f(1), f(0));
        pqzl::TEST_FAIL_WORKER.store(false, Relaxed);
        assert_eq!(r, (Err(NodeFault), Ok(false)), "{what}: no worker");
        #[cfg(feature = "pqzl-rust")]
        {
            let mut denied = 0;
            loop {
                deny::PASS.store(denied, Relaxed);
                deny::SIZE.store(2 * pqzl::N, Relaxed);
                let r = f(1);
                deny::SIZE.store(0, Relaxed);
                if r == Ok(true) {
                    break;
                }
                assert_eq!(r, Err(NodeFault), "{what}: block {denied} denied");
                denied += 1;
            }
            deny::PASS.store(0, Relaxed);
            assert!(
                denied >= 2,
                "{what}: {denied} blocks, one per encryption at least"
            );
        }
        assert_eq!(f(1), Ok(true), "{what}: again");
    }
}

/// `try_keygen` under a node fault: `Err(NodeFault)`, never the `Ok(None)` of a refused seed (which no known seed gives).
fn keygen_faults() {
    let ok = || pqzl::try_keygen(&[1; 32]).map(|k| k.is_some());
    assert_eq!(ok(), Ok(true), "control");
    pqzl::TEST_FAIL_WORKER.store(true, Relaxed);
    let r = ok();
    pqzl::TEST_FAIL_WORKER.store(false, Relaxed);
    assert_eq!(r, Err(NodeFault), "try_keygen: no worker");
    #[cfg(feature = "pqzl-rust")]
    {
        deny::SIZE.store(2 * pqzl::N, Relaxed);
        let r = ok();
        deny::SIZE.store(0, Relaxed);
        assert_eq!(r, Err(NodeFault), "try_keygen: Error::Memory");
    }
    assert_eq!(ok(), Ok(true), "again");
}

/// The first coefficient of `b` plus q / 2, mod q.
#[cfg(feature = "hazmat")]
fn half(b: &mut [u8]) {
    let c = u64::from_be_bytes(b[..8].try_into().unwrap());
    b[..8].copy_from_slice(&((c + pqz_ffi::stmt::Q / 2) % pqz_ffi::stmt::Q).to_be_bytes());
}

/// `try_dec_win` under a node fault (ARCH-POS-0013): with the worker gone every ciphertext gets the one `Err(NodeFault)`, one
/// that decrypts, one to another plaintext and one that is not canonical; with it there, the last is `Ok(None)`, as before.
#[cfg(feature = "hazmat")]
fn dec_faults() {
    let k = pqzl::keygen(&[1; 32]).expect("keygen");
    let c = pqzl::enc(&[&k.pk], &[[5; 16]], &[9; 32]).expect("enc");
    let good: [u8; pqzl::CT_BYTES] = [&c.u[..], &c.vs[0]].concat().try_into().unwrap();
    let mut other = good; // digit 15 of the plaintext moved by half the range: canonical still
    half(&mut other[pqzl::PK_BYTES + 15 * 8..]);
    let mut bad = good;
    bad[..8].fill(0xff); // a coefficient >= q
    let run =
        || [&good, &other, &bad].map(|ct| pqzl::try_dec_win(&k.s, ct, 0).map(|d| d.map(|d| d.0)));
    let r = run();
    assert_eq!(r[0], Ok(Some([5; 16])), "control: it decrypts");
    assert!(
        matches!(r[1], Ok(Some(_))) && r[1] != r[0],
        "control: another plaintext"
    );
    assert_eq!(r[2], Ok(None), "control: not canonical");
    pqzl::TEST_FAIL_WORKER.store(true, Relaxed);
    let f = run();
    pqzl::TEST_FAIL_WORKER.store(false, Relaxed);
    assert_eq!(f, [Err(NodeFault); 3], "try_dec_win: no worker, one answer");
    assert_eq!(run(), r, "again");
}

/// The process's allocator with two denials for the Rust backend's faults: allocations of exactly `SIZE` bytes (after the
/// first `PASS` of them), and of at least `FROM` bytes (0 = off).
#[cfg(feature = "pqzl-rust")]
mod deny {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    pub static SIZE: AtomicUsize = AtomicUsize::new(0);
    pub static PASS: AtomicUsize = AtomicUsize::new(0);
    pub static FROM: AtomicUsize = AtomicUsize::new(0);
    pub static DENIED: AtomicUsize = AtomicUsize::new(0);

    fn ok(n: usize) -> bool {
        let (s, f) = (SIZE.load(Relaxed), FROM.load(Relaxed));
        let pass = |p: usize| p.checked_sub(1);
        let sized = n == s && PASS.try_update(Relaxed, Relaxed, pass).is_err();
        let deny = sized || (f != 0 && n >= f);
        if deny {
            DENIED.fetch_add(1, Relaxed);
        }
        !deny
    }

    struct Deny;
    unsafe impl GlobalAlloc for Deny {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            if ok(l.size()) {
                unsafe { System.alloc(l) }
            } else {
                std::ptr::null_mut()
            }
        }
        unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
            if ok(l.size()) {
                unsafe { System.alloc_zeroed(l) }
            } else {
                std::ptr::null_mut()
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { System.dealloc(p, l) }
        }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
            if ok(n) {
                unsafe { System.realloc(p, l, n) }
            } else {
                std::ptr::null_mut()
            }
        }
    }

    #[global_allocator]
    static A: Deny = Deny;
}

/// The Rust backend: the fallible `Ctx` allocation, out of memory inside the core end to end, and the panic path.
#[cfg(feature = "pqzl-rust")]
fn rust_core_faults(input: &[u8]) {
    // the Ctx itself (about 41 KB, try_reserve_exact): NodeFault, out untouched; then the same input verifies
    pqzl::drop_ctx();
    deny::SIZE.store(std::mem::size_of::<::pqzl::Ctx>(), Relaxed);
    let d0 = deny::DENIED.load(Relaxed);
    assert_eq!(
        precompile(input),
        Err(Error::NodeFault),
        "Ctx allocation denied"
    );
    assert_eq!(c_abi(input), (PQZ_FFI_NODE_FAULT, [0xEE; 32]));
    assert!(deny::DENIED.load(Relaxed) >= d0 + 2);
    deny::SIZE.store(0, Relaxed);
    assert_eq!(precompile(input), Ok(VALID), "after the Ctx denial");
    // a fresh Ctx whose relation keys / SV tables cannot be allocated (every block of 1 MiB or more): the verifier's
    // Error::Memory is NodeFault (status 4, never …00); the Ctx survives and verifies once memory is back
    pqzl::drop_ctx();
    deny::FROM.store(1 << 20, Relaxed);
    let d0 = deny::DENIED.load(Relaxed);
    assert_eq!(
        precompile(input),
        Err(Error::NodeFault),
        "cache allocations denied"
    );
    assert_eq!(c_abi(input), (PQZ_FFI_NODE_FAULT, [0xEE; 32]));
    assert!(deny::DENIED.load(Relaxed) > d0);
    deny::FROM.store(0, Relaxed);
    assert_eq!(precompile(input), Ok(VALID), "after the cache denial");
    // a panic inside the core: caught, input-caused (…00, status 3), the Ctx dropped; then rebuilt and VALID
    pqzl::TEST_PANIC.store(true, Relaxed);
    assert_eq!(precompile(input), Ok(INVALID), "panic in the core");
    assert_eq!(c_abi(input), (PQZ_FFI_INTERNAL, INVALID));
    pqzl::TEST_PANIC.store(false, Relaxed);
    assert_eq!(precompile(input), Ok(VALID), "after the panic");
    eprintln!("Rust core faults: Ctx allocation denied → status 4; cache allocations ≥ 1 MiB denied → status 4; \
               panic in the core → …00 status 3; each time the same input VALID afterwards");
}

fn c_abi(inp: &[u8]) -> (i32, [u8; 32]) {
    let mut out = [0xEEu8; 32];
    let rc = unsafe { pqz_precompile(inp.as_ptr(), inp.len(), out.as_mut_ptr(), 32) };
    (rc, out)
}

/// The C backend: arena exhaustion (the Rust backend has no arena; its allocation failures are `pqzl`'s
/// `tests/memory.rs`).
#[cfg(not(feature = "pqzl-rust"))]
fn arena_exhaustion(input: &[u8], op: u8, st: &[u8], proof: &[u8]) {
    let r = fixture::cases(&PQZL_ID)
        .unwrap()
        .into_iter()
        .find(|c| c.form == stmt::Form::Register)
        .unwrap();
    let reg_input = stmt::input(
        r.op(),
        &r.stmt,
        &prove(r.op(), &r.stmt, &r.wit, &[7; 32]).unwrap(),
    );
    // arena exhaustion: `ARENA_MIB` (the set's probed band, above) holds A, R_REG's whole verify, and R_TX's ABDLOP keys
    // but not its whole verify; the core then fails gracefully (the specialised verifier's own allocations,
    // pqz_arena_try_alloc). Below the band the exhaustion is inside the relation's key generation (LaZer), which stops
    // the process (a trap since review round 2, Q-C; before it a SIGSEGV after writing past the shared sink: STATUS.md
    // Open 2).
    let mib: usize = std::env::var("PQZ_FAULT_ARENA_MIB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(ARENA_MIB);
    eprintln!("fault arena {mib} MiB");
    pqzl::TEST_ARENA_BYTES.store(mib << 20, Relaxed);
    pqzl::reinit(mib << 20);
    assert_eq!(precompile(input), Err(Error::NodeFault));
    assert_eq!(c_abi(input), (PQZ_FFI_NODE_FAULT, [0xEE; 32]));
    assert_eq!(pqzl::verify_fast(op, st, proof), Err(NodeFault));
    // the decoder's rejections need no core: still …00
    assert_eq!(precompile(&input[..input.len() - proof.len()]), Ok(INVALID));
    // each fault dropped the core (the three calls above each ran on a fresh core and faulted the same way); at the
    // SAME fixed size a fresh core verifies what fits (R_REG): never a stale, half-exhausted core
    assert_eq!(precompile(&reg_input), Ok(VALID), "fresh core at {mib} MiB");
    assert_eq!(precompile(&reg_input), Ok(VALID));
    pqzl::TEST_ARENA_BYTES.store(0, Relaxed);
    assert_eq!(
        precompile(input),
        Ok(VALID),
        "re-initialised after the fault"
    );
}
