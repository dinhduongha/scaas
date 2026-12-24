// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A fault of this process inside pqz-core is `Error::InternalFault`, never `Argument`, the answer a wrong input gets
//! (controller 2026-12-23, as Codex T4-2). This binary's allocator denies one block of 2N bytes, the core's noise vectors (its
//! only fallible allocations of that size), at a chosen place in the call; the same call answers once memory is back. Alone in
//! its process: the denial reaches every thread. UNAUDITED.
use pqz_ffi::stmt::N;
use scaas_ua::facade::pqz::enc;
use scaas_ua::wallet::{Error, Wallet};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

/// the size denied (0 = off), after the first `PASS` blocks of it
static SIZE: AtomicUsize = AtomicUsize::new(0);
static PASS: AtomicUsize = AtomicUsize::new(0);

fn ok(n: usize) -> bool {
    n != SIZE.load(SeqCst)
        || PASS
            .try_update(SeqCst, SeqCst, |p| p.checked_sub(1))
            .is_ok()
}

struct Deny;
// SAFETY: every call goes to `System`, or answers null, which `GlobalAlloc` allows
unsafe impl GlobalAlloc for Deny {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if ok(l.size()) {
            unsafe { System.alloc(l) }
        } else {
            std::ptr::null_mut()
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Deny = Deny;

/// `f`'s answers with its 2N-byte blocks denied one after another, from the first on, until it has none left to deny; the last
/// is its answer with memory for all.
fn sweep<T>(f: impl Fn() -> Result<T, Error>) -> Vec<Result<T, Error>> {
    let mut out = Vec::new();
    loop {
        PASS.store(out.len(), SeqCst);
        SIZE.store(2 * N, SeqCst);
        let r = f();
        SIZE.store(0, SeqCst);
        // a block was denied unless PASS was not used up
        let done = PASS.swap(0, SeqCst) > 0 || r.is_ok();
        out.push(r);
        if done {
            return out;
        }
    }
}

#[test]
fn a_fault_is_not_an_argument() {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let words = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let w = Wallet::from_mnemonic(words, "").unwrap();
    let pk: Vec<_> = (0..3).map(|a| w.pqz_key(a, 0).unwrap().pk()).collect();

    // the public encryption
    let two = [pk[0].clone(), pk[1].clone()];
    let r = enc(&[pk[0].clone(), pk[0].clone()], &[1, 2]);
    assert_eq!(r.err(), Some(Error::Argument), "control: equal keys");
    let all = sweep(|| enc(&two, &[1, 2]));
    let (last, faults) = all.split_last().unwrap();
    assert!(
        last.is_ok() && !faults.is_empty(),
        "{} denied",
        faults.len()
    );
    for (i, r) in faults.iter().enumerate() {
        assert_eq!(r.as_ref().err(), Some(&Error::InternalFault), "block {i}");
    }
    #[cfg(feature = "vectors")]
    debits(&w, &pk);
}

/// Ops 1, 2 and 7: every block of the key pair, which each call rebuilds first, and of the encryption.
#[cfg(feature = "vectors")]
fn debits(w: &Wallet, pk: &[Vec<u8>]) {
    use pqz_ffi::stmt::PQZL_ID;
    use serde_json::{json, Value};
    let hx = |b: &[u8]| format!("0x{}", hex::encode(b));
    let k = w.pqz_key(0, 0).unwrap();
    let (u, vs) = enc(&[k.pk()], &[1000]).unwrap();
    one_answer(&k, &[&u[..], &vs[0]].concat());
    let leg = |i: usize| json!({"pk": hx(&pk[i]), "ua": hx(&[0xB0 + i as u8; 32]), "amount": 5});
    for (cmd, own) in [
        (
            "rawProveTransfer",
            json!({"toUA": hx(&[0xB0; 32]), "pkT": hx(&pk[1]), "pkA": hx(&pk[2]), "amount": 300, "memoHash": hx(&[0xD1; 32])}),
        ),
        (
            "rawProveBurn",
            json!({"amount": 100, "recipient": hx(&[3; 32]), "memoHash": hx(&[0xD1; 32])}),
        ),
        (
            "rawProveTransferMulti",
            json!({"legs": [leg(1), leg(2)], "mode": "BUNDLE", "memoHash": hx(&[0; 32])}),
        ),
    ] {
        let mut req = json!({"chainId": 22779, "token": hx(&[0x11; 20]), "registry": hx(&[0x22; 20]), "fromUA": hx(&[0xA1; 32]),
            "beneficiaryUA": hx(&[0xA3; 32]), "fee": 7, "sendCounter": 4, "p": 5, "validUntilBlock": 1_000_000, "shieldIn": 0,
            "chainUid": hx(&[0xC1; 32]), "envelopeBinding": hx(&[0xE1; 32]), "proofSystemId": hx(&PQZL_ID),
            "T": hx(&[&u[..], &vs[0]].concat())});
        let own: Value = own;
        for (f, v) in own.as_object().unwrap() {
            req[f] = v.clone();
        }
        let bytes = req.to_string().into_bytes();
        let all = sweep(|| k.call(cmd, &bytes));
        let (last, faults) = all.split_last().unwrap();
        assert!(last.is_ok(), "{cmd}: {last:?}");
        // the key pair's noise vector and its blank, then the encryption's at least
        assert!(faults.len() > 2, "{cmd}: {} denied", faults.len());
        for (i, r) in faults.iter().enumerate() {
            assert_eq!(r.as_ref().err(), Some(&Error::InternalFault), "{cmd}: {i}");
        }
    }
}

/// ARCH-POS-0013, beside `tests/no_oracle.rs`: with the core not running, the calls that decrypt answer every ciphertext alike,
/// one that carries an amount and one that does not. Controls: with it running, they are told apart to the key's holder.
#[cfg(feature = "vectors")]
fn one_answer(k: &scaas_ua::facade::pqz::PqzKey, good: &[u8]) {
    use serde_json::json;
    let mut bad = good.to_vec();
    // digit 15 moved by half the plaintext's range: canonical, and the sum of its digits is negative, no amount
    let at = pqz_ffi::stmt::PK_BYTES + 15 * 8;
    let c = u64::from_be_bytes(bad[at..at + 8].try_into().unwrap());
    let c = (c + pqz_ffi::stmt::Q / 2) % pqz_ffi::stmt::Q;
    bad[at..at + 8].copy_from_slice(&c.to_be_bytes());
    let ask = |ct: &[u8]| {
        let req = json!({"ct": format!("0x{}", hex::encode(ct)), "window": 0});
        k.call("dec", req.to_string().as_bytes())
    };
    assert!(ask(good).is_ok(), "control: an amount");
    assert_eq!(ask(&bad).err(), Some(Error::Argument), "control: none");
    let denied = |ct: &[u8]| {
        SIZE.store(2 * N, SeqCst);
        let r = ask(ct);
        SIZE.store(0, SeqCst);
        r.err()
    };
    let (g, b) = (denied(good), denied(&bad));
    assert_eq!((&g, &b), (&Some(Error::InternalFault), &g), "one answer");
}
