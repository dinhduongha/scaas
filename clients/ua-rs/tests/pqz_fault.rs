// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A fault of this process inside pqz-core is `Error::InternalFault`, never `Argument`, the answer a wrong input gets
//! (controller 2026-12-23, as Codex T4-2). This binary's allocator denies one block of 2N bytes, the core's noise vectors (its
//! only fallible allocations of that size), or of [`VEC`] bytes, at a chosen place in the call; the same call answers once memory
//! is back. Alone in
//! its process: the denial reaches every thread. UNAUDITED.
#[cfg(all(feature = "vectors", not(feature = "pqz-set-n2816-kmax65536")))]
#[path = "support/pool_link.rs"]
mod pool_link;
#[cfg(all(feature = "vectors", not(feature = "pqz-set-n2816-kmax65536")))]
#[path = "support/pool_sink.rs"]
mod pool_sink;
#[cfg(all(feature = "vectors", not(feature = "pqz-set-n2816-kmax65536")))]
#[path = "support/pool_sink_credit.rs"]
mod pool_sink_credit;
#[cfg(all(feature = "vectors", not(feature = "pqz-set-n2816-kmax65536")))]
mod pqz_chain;
use pqz_ffi::stmt::N;
use scaas_ua::facade::pqz::enc;
use scaas_ua::wallet::{Error, Wallet};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

/// the size denied (0 = off), after the first `PASS` blocks of it
static SIZE: AtomicUsize = AtomicUsize::new(0);
static PASS: AtomicUsize = AtomicUsize::new(0);
/// a block was denied since the last look
static DENIED: AtomicBool = AtomicBool::new(false);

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
            DENIED.store(true, SeqCst);
            std::ptr::null_mut()
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Deny = Deny;

/// the core's vector of N coefficients (N / 64 polynomials of 64 words, a sign word and a flag), always asked for with a fallible
/// call: the only blocks a decryption asks for beside the key's
#[cfg(feature = "vectors")]
const VEC: usize = N / 64 * 528;

/// `f`'s answers with its blocks of `size` bytes denied one after another, from the first on, until it has none left to deny; the last
/// is its answer with memory for all.
fn sweep<T, E>(size: usize, f: impl Fn() -> Result<T, E>) -> Vec<Result<T, E>> {
    let mut out = Vec::new();
    loop {
        PASS.store(out.len(), SeqCst);
        SIZE.store(size, SeqCst);
        let r = f();
        SIZE.store(0, SeqCst);
        out.push(r);
        if !DENIED.swap(false, SeqCst) {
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
    let all = sweep(2 * N, || enc(&two, &[1, 2]));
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
    #[cfg(all(feature = "vectors", not(feature = "pqz-set-n2816-kmax65536")))]
    pool::reads(&w);
}

/// Every block `f` asks the core for, denied in turn, answers `fault`; with memory `f` answers `good`.
#[cfg(feature = "vectors")]
fn faults<T: PartialEq + std::fmt::Debug, E: PartialEq + std::fmt::Debug>(
    what: &str,
    f: impl Fn() -> Result<T, E>,
    good: &Result<T, E>,
    fault: &E,
) {
    for size in [2 * N, VEC] {
        let all = sweep(size, &f);
        let (last, faults) = all.split_last().unwrap();
        assert_eq!(last, good, "{what}: the answer");
        assert!(!faults.is_empty(), "{what}: none denied");
        for (i, r) in faults.iter().enumerate() {
            assert_eq!(r.as_ref().err(), Some(fault), "{what}: block {i} of {size}");
        }
    }
}

/// The re-encryption that recovers a debit leg's amount: the cosigner's check of a step 1 and step 2's own credit
/// (`leg_opened`). A fault is no verdict: neither `Refused` nor `Argument`.
#[cfg(feature = "vectors")]
fn own_leg(k: &scaas_ua::facade::pqz::PqzKey, stmt: &str) {
    use pqz_ffi::stmt::{self as st, Stmt};
    use scaas_ua::facade::pqz::{LegCheck, OwnLeg};
    let stmt = hex::decode(stmt.trim_start_matches("0x")).unwrap();
    let Stmt::Debit(d) = st::parse(1, &stmt).unwrap() else {
        panic!()
    };
    let pk = k.pk();
    let leg = OwnLeg {
        id: &d.header[st::H_ID],
        chain_uid: &d.header[st::H_CHAIN_UID],
        token: &[0x11; 20],
        from_ua: &d.header[st::H_FROM],
        send_counter: &d.header[st::H_SEND_COUNTER],
        salt: d.header[st::H_SALT][16..].try_into().unwrap(),
        pk_f: &pk,
        pk_t: d.pk_t.unwrap(),
        aud: d.form.audited(),
        multi: None,
        u: d.u,
        v: d.v_t.unwrap(),
    };
    let read = |l: &OwnLeg| match k.vectors_leg_amount(l) {
        Ok(LegCheck::Checked(x)) => Ok(Some(x.get())),
        Ok(LegCheck::Refused) => Ok(None),
        Err(e) => Err(e),
    };
    let fault = Error::InternalFault;
    faults("own leg", || read(&leg), &Ok(Some(300)), &fault);
    let mut v = leg.v.to_vec();
    v[7] ^= 1;
    let other = OwnLeg { v: &v, ..leg };
    faults("another's leg", || read(&other), &Ok(None), &fault);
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
        let all = sweep(2 * N, || k.call(cmd, &bytes));
        let (last, faults) = all.split_last().unwrap();
        assert!(last.is_ok(), "{cmd}: {last:?}");
        if cmd == "rawProveTransfer" {
            let v: Value = serde_json::from_str(last.as_ref().unwrap()).unwrap();
            own_leg(&k, v["stmt"].as_str().unwrap());
        }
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
    // every block denied in turn, the key's and the decryption's own
    let denied = |ct: &[u8]| {
        [2 * N, VEC].map(|size| {
            let mut all = sweep(size, || ask(ct).map(|_| ()));
            all.pop();
            all
        })
    };
    let (g, b) = (denied(good), denied(&bad));
    assert_eq!(g, b, "one answer");
    for all in &g {
        assert!(!all.is_empty() && all.iter().all(|r| *r == Err(Error::InternalFault)));
    }
}

/// The reads of a pool's ciphertexts (OC-1, C-02): the auditor's link under either key model, a scoped key's debit, the
/// auditor's sink credit.
#[cfg(all(feature = "vectors", not(feature = "pqz-set-n2816-kmax65536")))]
mod pool {
    use super::*;
    use crate::pool_link::{auditor, key_record, token, Page, AUD, NO, VERSION};
    use crate::pool_sink_credit::{word, Sink, AMOUNT};
    use crate::pqz_chain::{pack, TOKEN};
    use scaas_ua::facade::pqz_pool::PqzPoolLinkRecord;
    use scaas_ua::pqz3k::{Debit, PqzKeyHandle, Refused, LAYOUT, NOT_CHECKED};

    /// The payer, the payee and a history of theirs.
    mod rows {
        use super::*;
        use pqz_ffi::pool::hash as ph;
        use scaas_ua::facade::pqz_pool::*;
        use scaas_ua::wallet::{Expect, PqzPoolPayee};
        use serde_json::Value;
        include!("support/pool_history.rs");
        include!("support/pool_payee.rs");

        /// The payee's check of that credit in a scan: a fault is no dropped note, whether the credit is good or not.
        pub fn payee(k: &PqzKeyHandle, good: &Sink, bad: &Sink) {
            let mut w = world();
            w.hist = History::empty(token());
            let (h, q) = (w.hist.hash(), w.request(1, 3));
            w.hist.deposit([4; 8], HISTORY_PENDING, 1);
            let rho = [9; 8];
            let leaf = h.leaf(AMOUNT, true, 0, &h.pre(&q.terms().a_k, &rho));
            let note = PqzPoolNote {
                v: AMOUNT,
                beta: true,
                rho,
                deposit_no: 0,
                seed_leg: good.seed_leg,
            };
            let id = MemoId::Deposit([1; 16]);
            let d = w.payer.vectors_seal_os(&q.1, &w.t(), &note, &leaf, &id);
            let d = d.unwrap();
            w.hist
                .change(leaf, (d.kem_ct, d.sealed_note, d.creator_memo));
            let (pk, kem) = (k.pk(), k.open_kem_pk());
            let record = PqzPoolKeyRecord {
                scope: 2,
                version: VERSION,
                pqz_key_hash: pqz_key_hash(&pk).unwrap(),
                open_kem_hash: scaas_ua::keccak256(&kem),
            };
            let (l, deposits, v) = (w.hist.leaves(), w.hist.deposits(), w.versions());
            for (what, c, n) in [("payee", good, 1), ("payee, dropped", bad, 0)] {
                let code = c.code();
                let sink = PqzPoolSinkWords {
                    word: word(16, 16 + LAYOUT.pkp, false),
                    code: &code,
                    auditor: Some(PqzPoolReaderKey {
                        ua: AUD,
                        key: &pk,
                        open_kem: Some(&kem),
                        record: &record,
                    }),
                };
                let p = PqzPoolPages {
                    opening: true,
                    sinks: &[(0, sink)],
                    ..w.hist.pages(&l, &deposits, &v, &[], true)
                };
                let scan = || w.payee.pool_scan(&p).map(|s| s.notes.len());
                faults(what, scan, &Ok(n), &Error::InternalFault);
            }
        }
    }

    pub fn reads(w: &Wallet) {
        // the link on a `PRECOMPILE` token
        let k = w.pqz_key(4, 0).unwrap();
        let (u, vs) = enc(&[k.pk()], &[u64::from(NO)]).unwrap();
        let rec = PqzPoolLinkRecord {
            nullifier: [3; 8],
            salt: [0; 16],
            link_commit: [5; 8],
        };
        let page = Page::packed(&rec, &[pack(&u), pack(&vs[0])].concat(), false);
        let (t, r) = (token(), key_record(&k.pk(), VERSION));
        faults(
            "link",
            || k.pool_link_read(&AUD, &page.view(&t), &r),
            &Ok(NO),
            &Error::InternalFault,
        );
        // a scoped key's debit, of a public shield alone
        let k = auditor(w, AUD, VERSION);
        let d = Debit {
            token: TOKEN,
            last_debit: 0,
            own: None,
            window: &[],
            shield_in: 100,
        };
        let not_checked = Refused::Input(NOT_CHECKED);
        faults(
            "debit",
            || k.open_debit(&d).map(|o| o.balance),
            &Ok(100),
            &not_checked,
        );
        // the sink credit: a fault is not "unreadable", which an issuer may act on, and is alike for one that is
        let good = Sink::new(&k);
        faults("sink", || good.read(&k), &Ok(Some(AMOUNT)), &not_checked);
        let mut bad = good.clone();
        bad.v_t[7] ^= 1;
        faults("unreadable", || bad.read(&k), &Ok(None), &not_checked);
        rows::payee(&k, &good, &bad);
    }
}
