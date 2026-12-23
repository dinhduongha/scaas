// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed encryption and its guarded build under a fault of this process (Codex T4-2), and what they leave in freed memory
//! (T4, "Secrets"), in a process of their own: the hook disturbs every other PQZL call, and this binary's allocator reads each
//! block it frees. An unavailable worker is `NodeFault`, never the answer two equal keys get; the seed is not recorded, and the
//! same build succeeds afterwards. No block freed during a build, successful, refused or faulted, still holds an amount's
//! digits, a leg's noise or a group's seed (heap only: stack copies and spills are not seen). UNAUDITED.
use pqz_ffi::opening::{open_kem_pk, SealError, Sealer};
use pqz_ffi::pqzl::{self, NodeFault, PK_BYTES};
use pqz_ffi::tax::{Party, Payment};
use pqz_ffi::tax_enc::{enc_tax, grp_seed, Leg};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

const NEEDLES: usize = 16;
/// the first 16 bytes of each secret looked for; read while `ON`, written only while it is off
static mut WANT: [[u8; 16]; NEEDLES] = [[0; 16]; NEEDLES];
static COUNT: AtomicUsize = AtomicUsize::new(0);
static ON: AtomicBool = AtomicBool::new(false);
static FREED: AtomicUsize = AtomicUsize::new(0);
static DIRTY: AtomicUsize = AtomicUsize::new(0);

struct Watch;
// SAFETY: every call goes to `System`; `dealloc` only reads the live block before it frees it
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if ON.load(SeqCst) && l.size() >= 16 {
            let b = unsafe { std::slice::from_raw_parts(p, l.size()) };
            let want = unsafe { &*std::ptr::addr_of!(WANT) };
            FREED.fetch_add(1, SeqCst);
            let n = COUNT.load(SeqCst);
            if b.windows(16).any(|w| want[..n].iter().any(|x| x == w)) {
                DIRTY.fetch_add(1, SeqCst);
            }
        }
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static A: Watch = Watch;

fn look_for(secrets: &[[u8; 16]]) {
    assert!(!ON.load(SeqCst) && secrets.len() <= NEEDLES);
    // SAFETY: the allocator reads WANT only while ON
    let want = unsafe { &mut *std::ptr::addr_of_mut!(WANT) };
    want[..secrets.len()].copy_from_slice(secrets);
    COUNT.store(secrets.len(), SeqCst);
}

/// `f`'s result, with the blocks freed while it ran and those of them that held a secret
fn watched<R>(f: impl FnOnce() -> R) -> (R, usize, usize) {
    FREED.store(0, SeqCst);
    DIRTY.store(0, SeqCst);
    ON.store(true, SeqCst);
    let r = f();
    ON.store(false, SeqCst);
    (r, FREED.load(SeqCst), DIRTY.load(SeqCst))
}

fn worker_off(off: bool) {
    pqzl::TEST_FAIL_WORKER.store(off, SeqCst);
}

#[test]
fn tax_faults_and_freed_secrets() {
    let pk: Vec<Box<[u8; PK_BYTES]>> = (1..=5)
        .map(|b| pqzl::keygen(&[b; 32]).expect("keygen").pk.clone())
        .collect();
    let uas = [[0x11u8; 32], [0x22; 32], [0x33; 32], [0xA0; 32]];
    let kem = open_kem_pk(&[0x61; 96]);
    // sixteen digits each, so that none is found by chance
    let d: [[u8; 16]; 4] =
        core::array::from_fn(|k| core::array::from_fn(|i| ((7 * i + 3 * k + 1) % 16) as u8));
    let seed = [0x5E; 32];
    let legs: Vec<Leg> = (0..3)
        .map(|j| Leg {
            ua: &uas[j],
            pk: &pk[1 + j],
            d: d[j],
        })
        .collect();
    let enc = |split: bool| enc_tax(split, &pk[0], d[3], &legs, Some(&pk[4]), &seed);

    // the verdict and the fault, apart; the same call succeeds after the fault
    for split in [false, true] {
        assert!(matches!(enc(split), Ok(Some(_))), "the control");
        worker_off(true);
        assert!(matches!(enc(split), Err(NodeFault)), "no worker");
        // two equal keys are a verdict on the inputs, worker or not
        let r = enc_tax(split, &pk[1], d[3], &legs, None, &seed);
        assert!(matches!(r, Ok(None)), "equal keys");
        worker_off(false);
        assert!(matches!(enc(split), Ok(Some(_))), "again");
    }

    // the secrets of the build: the digits, the noise (little-endian halves), the group seeds
    let c = enc(true).unwrap().unwrap();
    let half =
        |e: &[i16; 16]| -> [u8; 16] { core::array::from_fn(|i| e[i / 2].to_le_bytes()[i % 2]) };
    let mut secrets: Vec<[u8; 16]> = d.to_vec();
    secrets.extend(c.e2.iter().chain([&c.e2_f]).chain(&c.e2_a).map(half));
    for (g, l) in [(1, &legs[..2]), (2, &legs[2..])] {
        secrets.push(grp_seed(&seed, g, l)[..16].try_into().unwrap());
    }
    assert_eq!(secrets.len(), 4 + 7 + 2);
    look_for(&secrets);
    // the allocator sees a secret in a freed block
    let (_, freed, dirty) = watched(|| drop(vec![d[0]; 3]));
    assert_eq!((freed, dirty), (1, 1), "the control: an uncleared block");

    let party = |i: usize| Party {
        ua: &uas[i],
        key_version: 1,
        pk: &pk[1 + i],
        kem_pk: &kem,
    };
    let ls: Vec<_> = (0..3).map(|j| (party(j), d[j])).collect();
    let p = Payment {
        chain_uid: &[0xC1; 32],
        token: &[0x70; 20],
        split: true,
        pk_f: &pk[0],
        d_f: d[3],
        legs: &ls,
        auditor: Some(party(3)),
        pay_id: &[0; 32],
        reference: None,
        envelopes: &[],
    };
    let mut s = Sealer::new();
    let build = |s: &mut Sealer, p: &Payment| s.build_tax(&seed, p).map(drop).err();
    worker_off(true);
    let (r, _, dirty) = watched(|| build(&mut s, &p));
    worker_off(false);
    assert_eq!((r, dirty), (Some(SealError::NodeFault), 0), "a fault");
    // not recorded: another payment takes the seed
    let other = Payment {
        pay_id: &[1; 32],
        ..p
    };
    let mut t = Sealer::new();
    worker_off(true);
    assert_eq!(build(&mut t, &p), Some(SealError::NodeFault));
    worker_off(false);
    assert_eq!(build(&mut t, &other), None, "the seed stayed free");
    let (r, freed, dirty) = watched(|| build(&mut s, &p));
    assert_eq!((r, dirty), (None, 0), "a build");
    assert!(freed > 10, "{freed} blocks freed");
    let (r, _, dirty) = watched(|| build(&mut s, &other));
    assert_eq!((r, dirty), (Some(SealError::SeedReused), 0), "a refusal");

    // op 16 in the library: a fault is no answer of the verify, and the prove's own code
    let c = pqz_ffi::fixture::tax_case((false, false, false)).expect("a case");
    let op = pqz_ffi::stmt::tax::OP_TRANSFER_TAX;
    let pf = pqz_ffi::prove(op, &c.stmt, &c.wit, &[7; 32]).expect("prove op 16");
    let x = pqz_ffi::stmt::input(op, &c.stmt, &pf);
    assert_eq!(pqz_ffi::verify_input(&x), Ok(true), "the control");
    worker_off(true);
    assert_eq!(pqz_ffi::verify_input(&x), Err(NodeFault));
    let r = pqz_ffi::prove(op, &c.stmt, &c.wit, &[7; 32]);
    worker_off(false);
    assert_eq!(r, Err(pqz_ffi::ProveError::Pqzl(-1)));
    assert_eq!(pqz_ffi::verify_input(&x), Ok(true), "again");
}
