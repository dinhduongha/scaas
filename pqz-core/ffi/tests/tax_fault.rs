// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed encryption and its guarded build under a fault of this process (Codex T4-2), and what they leave in freed memory
//! (T4, "Secrets"), in a process of their own: the hook disturbs every other PQZL call, and this binary's allocator reads each
//! block it frees. An unavailable worker, at any of the build's core calls, is `NodeFault`, never the answer two equal keys get; the seed is not recorded, and the
//! same build succeeds afterwards. No block freed during a build, successful, refused or faulted, still holds an amount's
//! digits, a leg's noise, a group's seed, a mask (`v` at zero digits) or a reference (heap only: stack copies and spills are not seen). UNAUDITED.
use pqz_ffi::opening::{open_kem_pk, SealError, Sealer};
use pqz_ffi::pqzl::{self, EncMulti, NodeFault, PK_BYTES};
use pqz_ffi::tax::{check_auditor, check_recipient, Group, GroupAuditor, GroupLeg};
use pqz_ffi::tax::{
    open_envelope, EnvelopeAt, EnvelopeTo, Party, Payment, RefContext, Reference, Source,
};
use pqz_ffi::tax_enc::{enc_tax, grp_seed, Leg};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

const NEEDLES: usize = 32;
/// the first 16 bytes of each secret looked for; read while `ON`, written only while it is off
static mut WANT: [[u8; 16]; NEEDLES] = [[0; 16]; NEEDLES];
static COUNT: AtomicUsize = AtomicUsize::new(0);
static ON: AtomicBool = AtomicBool::new(false);
static FREED: AtomicUsize = AtomicUsize::new(0);
static DIRTY: AtomicUsize = AtomicUsize::new(0);

struct Watch;
// SAFETY: every call goes to `System`; `dealloc` only reads the live block before it frees it. Every block starts zeroed, so that
// a buffer's spare capacity is initialised when `dealloc` reads it (Codex X2-6; `realloc` is `alloc`, copy, `dealloc`)
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(l) }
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

const R: Reference = Reference {
    salt: *b"a salt that is no chance finding",
    pay_no: *b"a payNo that is no chance either",
};

/// Both readers of the reference free the opened plaintext cleared, also when it does not commit to the `payId` asked for
/// (Codex X1-1, X2-1).
fn readers_clear_what_they_open(legs: &[Leg], seed: &[u8; 32], p: &Payment, kem: &[u8]) {
    let ctx = |pay_id| RefContext {
        chain_uid: p.chain_uid,
        token: p.token,
        payee: legs[0].ua,
        tax_account: legs[1].ua,
        auditor: p.auditor.expect("on").ua,
        pay_id,
        second_auditor: None,
    };
    let grp = grp_seed(seed, 1, &legs[..2]);
    let sealed = pqz_ffi::tax::hooks::sealed_ref(&ctx(p.pay_id), &grp, &R).unwrap();
    let forged = pqz_ffi::tax::hooks::sealed_ref(&ctx(&[7; 32]), &grp, &R).unwrap();
    let at = |pay_id| EnvelopeAt {
        family: 2,
        role: 0,
        chain_uid: p.chain_uid,
        token: p.token,
        recipient: legs[0].ua,
        kem_version: 1,
        pay_id,
    };
    let env = |at: &EnvelopeAt| pqz_ffi::tax::hooks::envelope(at, &R, kem, seed).unwrap();
    let (good, bad) = (env(&at(p.pay_id)), env(&at(&[7; 32])));
    let open = |at: &EnvelopeAt, e: &[u8]| open_envelope(at, &[0x61; 96], kem, e);
    let r = watched(|| pqz_ffi::tax::hooks::open_ref(&ctx(p.pay_id), &grp, &sealed));
    assert_eq!((r.0, r.2), (Some(R), 0), "the reference");
    let r = watched(|| pqz_ffi::tax::hooks::open_ref(&ctx(&[7; 32]), &grp, &forged));
    assert_eq!((r.0, r.2), (None, 0), "a reference of another payId");
    let r = watched(|| open(&at(p.pay_id), &good));
    assert_eq!((r.0, r.2), (Some(R), 0), "an envelope");
    let r = watched(|| open(&at(&[7; 32]), &bad));
    assert_eq!((r.0, r.2), (None, 0), "an envelope of another payId");
}

/// The two checks of a stored group: no worker is `Err(NodeFault)`, never the `Ok(None)` a wallet marks, and nothing they free
/// holds a secret, whatever they answer (PQH-1). A credit whose opening does not open is refused before the core is asked.
fn a_check_that_did_not_run_is_no_skip(seed: &[u8; 32], p: &Payment) {
    let b = Sealer::new().build_tax(seed, p).expect("a build");
    let opening = |k: usize| &b.openings[k].bytes[..]; // payee, tax account, auditor, ...
    let leg = |j: usize| GroupLeg {
        who: p.legs[j].0,
        v: &b.enc.v[j],
        opening: opening(j),
    };
    let legs = [leg(0), leg(1)];
    let c = Group {
        chain_uid: p.chain_uid,
        token: p.token,
        u: &b.enc.groups[0].u,
        legs: &legs,
        auditor: p.auditor.map(|who| GroupAuditor {
            who,
            vs: &b.enc.v_a[..2],
            opening: opening(2),
        }),
        second: None,
    };
    let swapped = [leg(1), leg(0)];
    let bad = Group {
        legs: &swapped,
        ..c
    };
    let kem_seed = [0x61; 96];
    let recipient = |c: &Group| check_recipient(&kem_seed, c, 0).map(|r| r.map(|x| x.d));
    let auditor = |c: &Group| check_auditor(&kem_seed, c).map(|r| r.map(|x| x.0.len()));
    let amount = p.legs[0].1;
    for off in [false, true] {
        worker_off(off);
        let (r, _, dirty) = watched(|| recipient(&c));
        let want = if off {
            Err(NodeFault)
        } else {
            Ok(Some(amount))
        };
        assert_eq!((r, dirty), (want, 0), "the recipient, no worker: {off}");
        let (r, _, dirty) = watched(|| auditor(&c));
        let want = if off { Err(NodeFault) } else { Ok(Some(2)) };
        assert_eq!((r, dirty), (want, 0), "the auditor, no worker: {off}");
        let (r, _, dirty) = watched(|| recipient(&bad));
        assert_eq!((r, dirty), (Ok(None), 0), "another's opening: {off}");
    }
    worker_off(false);
    // an accepted credit's digits, both legs', and seed are cleared when it is dropped (TM-X2-1)
    let r = check_recipient(&kem_seed, &c, 0).expect("no fault");
    let r = Box::new(r.expect("reads"));
    let (_, freed, dirty) = watched(|| drop(r));
    assert_eq!((freed, dirty), (1, 0), "a dropped Recipient");
}

/// What no build takes is `Refused` before the encryption is asked for: with no worker, where a payment in shape is
/// `NodeFault` (Codex X2-3, X2-4).
fn a_payment_out_of_shape_reaches_no_core_call(
    seed: &[u8; 32],
    p: &Payment,
    w: &Party,
    kem: &[u8],
) {
    let build = |p: &Payment| Sealer::new().build_tax(seed, p).map(drop).err();
    let ls = p.legs;
    let to = |role, kem_pk| EnvelopeTo {
        role,
        ua: w.ua,
        kem_version: 1,
        kem_pk,
    };
    let plain = Payment { split: false, ..*p };
    let four = [ls[0], ls[1], ls[2], ls[2]];
    let mut no_ua = ls.to_vec();
    no_ua[2].0.ua = &[0; 32];
    let mut short = ls.to_vec();
    short[1].0.kem_pk = &kem[..1600];
    let auditor = p.auditor.map(|a| Party {
        kem_pk: &kem[..1600],
        ..a
    });
    let three = [to(0, kem), to(1, kem), to(1, kem)];
    let cut = [to(0, &kem[..1600])];
    worker_off(true);
    for (name, q, want) in [
        ("the control", *p, SealError::NodeFault),
        ("the control, S = 0", plain, SealError::NodeFault),
        (
            "one leg",
            Payment {
                legs: &ls[..1],
                ..*p
            },
            SealError::Refused,
        ),
        (
            "four legs",
            Payment { legs: &four, ..*p },
            SealError::Refused,
        ),
        (
            "a fee leg to UA 0",
            Payment { legs: &no_ua, ..*p },
            SealError::Refused,
        ),
        (
            "a short opening KEM key",
            Payment { legs: &short, ..*p },
            SealError::Refused,
        ),
        (
            "the auditor's",
            Payment { auditor, ..*p },
            SealError::Refused,
        ),
        (
            "three envelopes",
            Payment {
                envelopes: &three,
                ..plain
            },
            SealError::Refused,
        ),
        (
            "a short payment KEM key",
            Payment {
                envelopes: &cut,
                ..plain
            },
            SealError::Refused,
        ),
    ] {
        assert_eq!(build(&q), Some(want), "{name}");
    }
    // S = 0 reads no opening KEM key
    let q = Payment {
        legs: &short,
        ..plain
    };
    assert_eq!(build(&q), Some(SealError::NodeFault), "unread keys");
    worker_off(false);
}

/// Op 1's seal guard and aad clear their packed copies too (fourth review OS-1, `opening.rs`): a refused seal (the seed taken by
/// another credit) and a seal its KEM key refuses free no packed copy of the credit's ciphertexts.
fn op1_packed_copies_cleared(pk: &[Box<[u8; PK_BYTES]>], kem: &[u8]) {
    use pqz_ffi::opening::{leg_seed, pack, Credit, Party as Reader, Role};
    let (to, seed) = ([0x11u8; 32], [9u8; 32]);
    let d: [u8; 16] = core::array::from_fn(|i| ((5 * i + 2) % 16) as u8);
    let own = pqzl::enc(&[&pk[0]], &[d], &seed).expect("the sender's part");
    let leg = pqzl::enc(&[&pk[1]], &[d], &leg_seed(&seed, &to, &pk[1])).expect("the leg");
    let mut not_one = kem.to_vec();
    not_one[0] = 2;
    let credit = |kem_pk| Credit {
        chain_uid: &[0xC1; 32],
        token: &[0x70; 20],
        u: &leg.u,
        to: Reader {
            ua: &to,
            key_version: 0,
            pk: &pk[1],
            kem_pk,
            v: &leg.vs[0],
            opening: &[],
        },
        auditor: None,
    };
    let head = |v: &[u8; 128]| -> [u8; 16] { pack(v)[..16].try_into().unwrap() };
    look_for(&[head(&leg.vs[0]), head(&own.vs[0])]);
    let seal = |s: &mut Sealer, kem_pk, v: &[u8; 128]| {
        s.seal_leg(&seed, Role::Recipient, &credit(kem_pk), &own.u, v)
            .map(drop)
    };
    let mut s = Sealer::new();
    let (r, _, dirty) = watched(|| seal(&mut s, &not_one[..], &own.vs[0]));
    assert_eq!(
        (r, dirty),
        (Err(SealError::Refused), 0),
        "op 1: a KEM key not of scheme 1"
    );
    assert_eq!(seal(&mut s, kem, &own.vs[0]), Ok(()), "op 1: the control");
    let (r, _, dirty) = watched(|| seal(&mut s, kem, &[3; 128]));
    assert_eq!(
        (r, dirty),
        (Err(SealError::SeedReused), 0),
        "op 1: a refusal"
    );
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
    // the masks: what a freed copy of them and the published ciphertexts give is the digits (Codex X1-2, X2-2)
    let zero: Vec<Leg> = legs.iter().map(|l| Leg { d: [0; 16], ..*l }).collect();
    let z = enc_tax(true, &pk[0], [0; 16], &zero, Some(&pk[4]), &seed);
    let head = |v: &[u8; 128]| -> [u8; 16] { v[..16].try_into().unwrap() };
    let vs = |c: &EncMulti| -> Vec<[u8; 16]> {
        c.v.iter().chain([&c.v_f]).chain(&c.v_a).map(head).collect()
    };
    secrets.extend(vs(&z.unwrap().unwrap()));
    secrets.extend([R.salt, R.pay_no].map(|x| <[u8; 16]>::try_from(&x[..16]).unwrap()));
    assert_eq!(secrets.len(), 4 + 7 + 2 + 7 + 2);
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
        source: Source::Balance {
            pk_f: &pk[0],
            d_f: d[3],
        },
        legs: &ls,
        auditor: Some(party(3)),
        pay_id: &R.pay_id(),
        reference: Some(R),
        envelopes: &[],
        second: None,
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
        reference: None,
        ..p
    };
    let mut t = Sealer::new();
    worker_off(true);
    assert_eq!(build(&mut t, &p), Some(SealError::NodeFault));
    worker_off(false);
    assert_eq!(build(&mut t, &other), None, "the seed stayed free");
    // a fault at each of the six core calls, three groups encrypted and then rebuilt at zero digits; each on a fresh table, then
    // another payment under the seed, which a seed recorded too early would refuse (fourth review X2-4)
    let fault_at = |n: usize, t: &mut Sealer| {
        pqzl::TEST_FAIL_WORKER_AT.store(n, SeqCst);
        let (r, _, dirty) = watched(|| build(t, &p));
        assert_eq!(pqzl::TEST_FAIL_WORKER_AT.load(SeqCst), 0, "call {n} ran");
        (r, dirty)
    };
    for n in 1..=6 {
        let mut t = Sealer::new();
        let (r, dirty) = fault_at(n, &mut t);
        assert_eq!(r, Some(SealError::NodeFault), "a fault at call {n}");
        assert_eq!(dirty, 0, "freed secrets after a fault at call {n}");
        assert_eq!(
            build(&mut t, &other),
            None,
            "call {n}: the seed stayed free"
        );
    }
    let (r, freed, dirty) = watched(|| build(&mut s, &p));
    assert_eq!((r, dirty), (None, 0), "a build");
    assert!(freed > 10, "{freed} blocks freed");
    let (r, _, dirty) = watched(|| build(&mut s, &other));
    assert_eq!((r, dirty), (Some(SealError::SeedReused), 0), "a refusal");
    // a pool payout from the same seed: the same two groups without the sender's, four core calls
    let pool = Payment {
        source: Source::Pool {
            nf: &[3; 64],
            salt: &[4; 16],
        },
        ..p
    };
    let mut t = Sealer::new();
    for n in 1..=4 {
        pqzl::TEST_FAIL_WORKER_AT.store(n, SeqCst);
        let (r, _, dirty) = watched(|| build(&mut t, &pool));
        assert_eq!(
            pqzl::TEST_FAIL_WORKER_AT.load(SeqCst),
            0,
            "pool: call {n} ran"
        );
        assert_eq!(
            (r, dirty),
            (Some(SealError::NodeFault), 0),
            "pool: a fault at call {n}"
        );
    }
    assert_eq!(build(&mut t, &p), None, "pool: a fault records no seed");
    let (r, freed, dirty) = watched(|| build(&mut Sealer::new(), &pool));
    assert_eq!((r, dirty), (None, 0), "a pool build");
    assert!(freed > 10, "{freed} blocks freed");
    // the ciphertexts a refusal or a fault drops: beside those the seed published they give the digits' differences. Also their
    // packed copies, which the fingerprint and the openings' aad hash (fourth review OA-1, OS-1)
    let packed = |c: &EncMulti| -> Vec<[u8; 16]> {
        let all = c.v.iter().chain([&c.v_f]).chain(&c.v_a);
        all.map(|v| pqz_ffi::opening::pack(v)[..16].try_into().unwrap())
            .collect()
    };
    look_for(&[vs(&c), packed(&c)].concat());
    let (r, _, dirty) = watched(|| build(&mut s, &other));
    assert_eq!(
        (r, dirty),
        (Some(SealError::SeedReused), 0),
        "its ciphertexts"
    );
    // calls 4 to 6: the fingerprint is taken, the rebuild at zero digits faults
    for n in 4..=6 {
        let (r, dirty) = fault_at(n, &mut Sealer::new());
        assert_eq!(
            (r, dirty),
            (Some(SealError::NodeFault), 0),
            "the ciphertexts of a fault at call {n}"
        );
    }
    // a refusal at the openings, after the fingerprint: a KEM key of the right length, not of scheme 1 (the aad's packed copies)
    let mut not_one = kem.clone();
    not_one[0] = 2;
    let ls2: Vec<_> = (0..3)
        .map(|j| {
            let w = party(j);
            let k = if j == 1 { &not_one[..] } else { w.kem_pk };
            (Party { kem_pk: k, ..w }, d[j])
        })
        .collect();
    let q = Payment { legs: &ls2, ..p };
    let (r, _, dirty) = watched(|| build(&mut Sealer::new(), &q));
    assert_eq!(
        (r, dirty),
        (Some(SealError::Refused), 0),
        "a refusal at the openings"
    );
    op1_packed_copies_cleared(&pk, &kem);
    look_for(&secrets);
    readers_clear_what_they_open(&legs, &seed, &p, &kem);
    a_check_that_did_not_run_is_no_skip(&seed, &p);
    a_payment_out_of_shape_reaches_no_core_call(&seed, &p, &party(0), &kem);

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
