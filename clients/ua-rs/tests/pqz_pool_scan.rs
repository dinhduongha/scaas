// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 16 (PQP-0112, PQP-0092's per-record scan, PQP-0126's versions; controller call 11; R2-1, R2-6, X5-3; A-4):
//! `poolScan` over the words of `entries.json`'s scripted history replayed by `tests/support/pool_history.rs`, extended by
//! deliveries the product's payer sealed to the payee; each note's leaf rebuilt before it is reported; the kept entries sealed
//! per handle, rechecked against the read's words and counts before any use; the SDK's own records in their second form.
//! UNAUDITED.
#![cfg(not(feature = "pqz-set-n2816-kmax65536"))]
use pqz_ffi::pool::hash as ph;
use scaas_ua::facade::pqz_pool::{
    deposit_lines, Elem, PqzPoolDeliveryWords, PqzPoolDepositWords, PqzPoolDomain, PqzPoolIdentity,
    PqzPoolIssueRead, PqzPoolModes, PqzPoolPages, PqzPoolPublicArgs, PqzPoolRecordScope,
    PqzPoolRequest, PqzPoolRequestOrigin, PqzPoolScanned, PqzPoolSpend, PqzPoolToken,
    POOL_SCAN_MAX,
};
use scaas_ua::wallet::{Error, Expect, PqzPoolPayee, Wallet};
use serde_json::Value;

include!("support/pool_history.rs");

include!("support/pool_payee.rs");

#[test]
fn scan_finds_received_notes() {
    let mut w = world();
    let before = w.hist.next_index;
    let (n1, i1) = w.pay(1, 1, false);
    let (n2, i2) = w.pay(1, 2, false);
    assert_eq!(u64::from(i1), before, "landed after the replayed history");
    let s = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    let got: Vec<_> = s
        .notes
        .iter()
        .map(|n| {
            (
                n.identity,
                n.position,
                n.v,
                n.beta,
                n.k,
                n.kem_version,
                n.deposit_no,
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (PqzPoolIdentity::Deposit(n1), Some(i1), V, false, 1, 1, n1),
            (PqzPoolIdentity::Deposit(n2), Some(i2), V, false, 2, 1, n2),
        ]
    );
    assert_eq!(s.kept.len(), 2);
    assert!(s.unmatched.is_empty());
    // the payer's root rebuilds none of the payee's hashes: no version taken, nothing found
    let s = scan_all(&w, &w.hist, &[], |p| w.payer.pool_scan(p)).unwrap();
    assert!(s.notes.is_empty() && s.kept.is_empty());
}

/// Zeroes the stack below its caller, or with `mark` leaves it non-zero.
#[cfg(target_os = "linux")]
#[inline(never)]
fn stack_below(mark: u8) {
    std::hint::black_box(&[mark; 128 * 1024]);
}

/// ML-KEM goes some 55 to 60 KiB down in a scan and in a payment KEM key: nothing of it is left there. The dead stack as the kernel
/// sees it, from 8 KiB below this test (the frames that return after the clear) to 96, but for addresses of code: each clear leaves the
/// return address of its own `memset` under what it cleared. A release build's figures alone: a debug build's own frames go deeper.
#[cfg(target_os = "linux")]
#[cfg_attr(
    debug_assertions,
    ignore = "a release build's depths: cargo test --release"
)]
#[test]
fn a_scan_and_a_kem_key_leave_nothing_on_the_stack() {
    use std::os::unix::fs::FileExt;
    let test = || {
        let mem = std::fs::File::open("/proc/self/mem").unwrap();
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let code: Vec<_> = maps
            .lines()
            .filter(|l| l.contains(" r-xp "))
            .map(|l| {
                let (from, to) = l.split_once(' ').unwrap().0.split_once('-').unwrap();
                let at = |x| usize::from_str_radix(x, 16).unwrap();
                at(from)..at(to)
            })
            .collect();
        let mut below = vec![0u8; 88 * 1024];
        let mut left = || {
            let here = 0u8;
            let here = std::ptr::from_ref(std::hint::black_box(&here)) as usize & !7;
            mem.read_exact_at(&mut below, (here - 96 * 1024) as u64)
                .unwrap();
            // the deepest word that is neither zero nor an address of code, in bytes below here
            below
                .as_chunks::<8>()
                .0
                .iter()
                .map(|w| u64::from_le_bytes(*w) as usize)
                .position(|w| w != 0 && !code.iter().any(|c| c.contains(&w)))
                .map(|at| 96 * 1024 - 8 * at)
        };
        let mut w = world();
        w.pay(1, 1, false);
        let (l, d, v) = (w.hist.leaves(), w.hist.deposits(), w.versions());
        let pages = w.hist.pages(&l, &d, &v, &[], false);
        let other = Wallet::generate().unwrap().0;
        stack_below(0xa7);
        assert_eq!(left(), Some(96 * 1024), "the control: a dead frame is seen");
        let scan = || assert_eq!(w.payee.pool_scan(&pages).unwrap().notes.len(), 1);
        let key = || drop(other.payment_kem_key([3; 32], 2, 9).unwrap());
        let uses: [(&str, &dyn Fn()); 2] = [("a scan", &scan), ("a KEM key", &key)];
        for (name, of) in uses {
            stack_below(0);
            of();
            assert_eq!(left(), None, "after {name}");
        }
    };
    let big = std::thread::Builder::new().stack_size(8 << 20);
    big.spawn(test).unwrap().join().unwrap();
}

/// What a scan clears of the stack grows by the note, a few 64 KiB each: another's delivery two (the version's seed, its
/// decapsulation), an own one those of its rebuild and entry too.
#[cfg(feature = "vectors")]
#[test]
fn scan_clears_the_stack_a_few_times_a_note() {
    use scaas_ua::wallet::vectors_stack_clears as clears;
    let mut w = world();
    let scan = |w: &World, hist: &History| {
        let before = clears();
        let n = scan_all(w, hist, &[], |p| w.payee.pool_scan(p))
            .unwrap()
            .notes
            .len();
        (n, clears() - before)
    };
    w.pay(1, 1, false);
    let one = scan(&w, &w.hist);
    w.pay(1, 2, false);
    let two = scan(&w, &w.hist);
    let mut other = w.hist.clone();
    other.deliveries.last_mut().unwrap().sealed_note[0] ^= 1;
    let not = scan(&w, &other);
    assert_eq!((one.0, two.0, not.0), (1, 2, 1));
    let (own, others) = (two.1 - one.1, not.1 - one.1);
    println!("clears per note: own {own}, another's {others}");
    assert_eq!(others, 2);
    assert!((3..=12).contains(&own), "{own}");
}

#[test]
fn scan_drops_a_note_whose_leaf_does_not_rebuild() {
    let mut w = world();
    let (_, i) = w.pay(1, 1, false);
    let control = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!(control.notes.len(), 1, "control: the canonical leaf");
    let mut other = w.hist.clone();
    other.leaves.insert(i, [7; 8]);
    let s = scan_all(&w, &other, &[], |p| w.payee.pool_scan(p)).unwrap();
    assert!(
        s.notes.is_empty() && s.kept.is_empty(),
        "another leaf there: dropped, nothing kept"
    );
    // the deposit record's commitment changed, the leaf as landed: dropped (R2-1)
    let mut other = w.hist.clone();
    let n = other.deposit_count - 1;
    other.deposits.get_mut(&n).unwrap().commitment = [5; 8];
    let s = scan_all(&w, &other, &[], |p| w.payee.pool_scan(p)).unwrap();
    assert!(s.notes.is_empty(), "another commitment: dropped");
}

#[test]
fn scan_incoming_handle_returns_no_nullifier() {
    let mut w = world();
    w.pay(1, 1, false);
    for creator in [false, true] {
        let (l, d, v) = (w.hist.leaves(), w.hist.deposits(), w.versions());
        let p = w.hist.pages(&l, &d, &v, &[], creator);
        let spend = w.payee.pool_scan(&p).unwrap();
        assert!(
            spend.notes[0].nullifier.is_some(),
            "control: the spend handle's"
        );
        let full = w.payee.full_view().unwrap().pool_scan(&p).unwrap();
        assert_eq!(
            full.notes[0].nullifier, spend.notes[0].nullifier,
            "the full handle's is the same"
        );
        for inc in [
            w.payee.incoming_view(None).unwrap(),
            w.payee.incoming_view(Some(1)).unwrap(),
        ] {
            let s = inc.pool_scan(&p).unwrap();
            assert_eq!(s.notes.len(), 1, "the incoming handle finds the note");
            assert_eq!(
                s.notes[0].nullifier, None,
                "creator {creator}: no nullifier on an incoming handle"
            );
        }
    }
}

/// LR-2: a locked wallet answers `KeyRevoked` on every tier and in both modes, never "nothing found": a caller would move its
/// checkpoint past notes no key was tried on.
#[test]
fn scan_of_a_locked_wallet_is_key_revoked() {
    let mut w = world();
    w.pay(1, 1, false);
    let (l, d, v) = (w.hist.leaves(), w.hist.deposits(), w.versions());
    let (full, shared, one) = (
        w.payee.full_view().unwrap(),
        w.payee.incoming_view(None).unwrap(),
        w.payee.incoming_view(Some(1)).unwrap(),
    );
    let run = |creator| {
        let p = w.hist.pages(&l, &d, &v, &[], creator);
        [
            ("spend", w.payee.pool_scan(&p)),
            ("full", full.pool_scan(&p)),
            ("incoming", shared.pool_scan(&p)),
            ("one version", one.pool_scan(&p)),
        ]
    };
    for creator in [false, true] {
        for (what, r) in run(creator) {
            assert_eq!(r.unwrap().notes.len(), 1, "control: {what}");
        }
    }
    w._w.1.lock();
    for creator in [false, true] {
        for (what, r) in run(creator) {
            assert_eq!(
                r.err(),
                Some(Error::KeyRevoked),
                "{what}, creator {creator}"
            );
        }
    }
}

#[test]
fn scan_returns_the_opening_version() {
    let mut w = world();
    let (n1, _) = w.pay(1, 4, false);
    let (n2, _) = w.pay(2, 4, false);
    let s = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    let got: Vec<_> = s
        .notes
        .iter()
        .map(|n| (n.deposit_no, n.k, n.kem_version))
        .collect();
    assert_eq!(
        got,
        [(n1, 4, 1), (n2, 4, 2)],
        "one k under two versions told apart"
    );
}

#[test]
fn scan_takes_a_new_version_only_when_the_root_rebuilds_it() {
    let mut w = world();
    w.pay(2, 1, false);
    let (l, d) = (w.hist.leaves(), w.hist.deposits());
    let wrong = [(1, w.hash(1)), (2, [0xEE; 32])];
    let s = w
        .payee
        .pool_scan(&w.hist.pages(&l, &d, &wrong, &[], false))
        .unwrap();
    assert!(
        s.notes.is_empty(),
        "version 2 read under another hash: not taken"
    );
    let right = [(1, w.hash(1)), (2, w.hash(2))];
    let s = w
        .payee
        .pool_scan(&w.hist.pages(&l, &d, &right, &[], false))
        .unwrap();
    assert_eq!(s.notes.len(), 1, "control: its own hash");
    // a per-version handle takes its own version only
    let s = w
        .payee
        .incoming_view(Some(1))
        .unwrap()
        .pool_scan(&w.hist.pages(&l, &d, &right, &[], false))
        .unwrap();
    assert!(
        s.notes.is_empty(),
        "version 1's handle: version 2's note not opened"
    );
}

#[test]
fn scan_refuses_bad_pages_before_the_key() {
    let mut w = world();
    w.pay(1, 1, false);
    let (l, d, v) = (w.hist.leaves(), w.hist.deposits(), w.versions());
    let good = w.hist.pages(&l, &d, &v, &[], false);
    assert_eq!(w.payee.pool_scan(&good).unwrap().notes.len(), 1, "control");
    let bad_rec = {
        let mut r = w.hist.deliveries.clone();
        r[0].kem_ct.pop();
        r
    };
    let q = ph::constants(w.t().set, w.t().matrix).q;
    let bad_leaf = {
        let mut l = l.clone();
        l[0].1[0] = q;
        l
    };
    let twice = [l.clone(), l[..1].to_vec()].concat();
    let cases: Vec<(&str, PqzPoolPages)> = vec![
        (
            "no reads agreed",
            PqzPoolPages {
                reads_agreed: false,
                ..good
            },
        ),
        (
            "no leaf count",
            PqzPoolPages {
                next_index: None,
                ..good
            },
        ),
        (
            "no deposit count",
            PqzPoolPages {
                deposit_count: None,
                ..good
            },
        ),
        (
            "past the delivery count",
            PqzPoolPages {
                delivery_count: 0,
                ..good
            },
        ),
        (
            "kemCt short",
            PqzPoolPages {
                deliveries: &bad_rec,
                ..good
            },
        ),
        (
            "a word >= q",
            PqzPoolPages {
                leaves: &bad_leaf,
                ..good
            },
        ),
        (
            "a leaf given twice",
            PqzPoolPages {
                leaves: &twice,
                ..good
            },
        ),
    ];
    for (name, p) in cases {
        assert_eq!(
            w.payee.pool_scan(&p).unwrap_err(),
            Error::Argument,
            "{name}"
        );
    }
    let opening = PqzPoolPages {
        opening: true,
        ..good
    };
    assert_eq!(
        w.payee.pool_scan(&opening).unwrap().notes.len(),
        1,
        "a public deposit on a token with openings: its record settles it"
    );
}

/// Anyone writes delivery records: bytes of the lengths the token requires (`requireDelivery`), and notes of any words sealed to the
/// payee's own request. None is an error of the call, which would hide every other record of the page: each is left out alone.
#[cfg(feature = "vectors")]
#[test]
fn scan_takes_any_record_the_token_takes() {
    use scaas_ua::facade::pqz_pool::{MemoId, PqzPoolNote};
    let mut n = 0u64;
    let mut next = || {
        n += 1;
        u64::from_be_bytes(
            scaas_ua::keccak256(&n.to_be_bytes())[..8]
                .try_into()
                .unwrap(),
        )
    };
    let mut w = world();
    let (no, _) = w.pay(1, 1, false);
    let t = w.t();
    let q = ph::constants(t.set, t.matrix).q;
    let req = w.request(1, 1).1;
    for i in 0..48u32 {
        let (p, change): (Elem, _) = (core::array::from_fn(|_| next() % q), i % 2 == 1);
        // the word the record's anchor will be: the deposit's commitment, a change's leaf
        let d = if i % 4 < 2 {
            let mut bytes = |n: usize| (0..n).map(|_| next() as u8).collect::<Vec<u8>>();
            (bytes(1_600), bytes(133), bytes(81))
        } else {
            let mut rho: Elem = core::array::from_fn(|_| next() % q);
            // one word of rho in turn: the least and the greatest that no field element is, and any
            match i % 12 {
                2 | 3 => rho[i as usize % 8] = q,
                6 | 7 => rho[i as usize % 8] = u64::MAX,
                _ => {}
            }
            let edge = [
                0,
                no,
                w.hist.deposit_count,
                u64::from(u32::MAX) + 1,
                u64::MAX,
                next(),
            ];
            let note = PqzPoolNote {
                v: [0, V, u64::MAX, next()][i as usize / 4 % 4],
                beta: next() % 2 == 1,
                rho,
                deposit_no: edge[next() as usize % edge.len()],
                seed_leg: core::array::from_fn(|_| next() as u8),
            };
            let k = [1, 2, 0, u32::MAX, next() as u32][next() as usize % 5];
            let id = MemoId::Deposit([i as u8; 16]);
            let beta = [u8::from(note.beta), 2, u8::MAX][next() as usize % 3];
            let d = w
                .payer
                .vectors_seal_k(&req, &t, &note, (k, beta), &p, &id)
                .unwrap();
            (d.kem_ct, d.sealed_note, d.creator_memo)
        };
        match change {
            true => _ = w.hist.change(p, d),
            false => _ = w.hist.public_deposit(p, V, false, Some(d)),
        }
    }
    for opening in [false, true] {
        let (l, d, v) = (w.hist.leaves(), w.hist.deposits(), w.versions());
        let mut p = w.hist.pages(&l, &d, &v, &[], false);
        p.opening = opening;
        let s = w.payee.pool_scan(&p).unwrap();
        let got: Vec<_> = s.notes.iter().map(|n| (n.identity, n.v)).collect();
        assert_eq!(
            got,
            [(PqzPoolIdentity::Deposit(no), V)],
            "opening {opening}"
        );
        assert!(s.unmatched.is_empty());
    }
}

// ------------------------------------------------------------------ the kept entries

#[test]
fn kept_box_round_trips() {
    let mut w = world();
    let (n1, _) = w.pay(1, 1, false);
    let (n2, _) = w.pay(1, 2, false);
    let first = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    let mut bare = w.hist.clone();
    bare.deliveries.clear();
    // each earlier entry, handed back alone, is still used (no entry displaced; R2-6)
    for (k, n) in first.kept.iter().zip([n1, n2]) {
        let s = scan_all(&w, &bare, &[k.entry.as_str()], |p| w.payee.pool_scan(p)).unwrap();
        assert_eq!(s.notes.len(), 1, "from the box alone, the record withheld");
        assert_eq!(s.notes[0].identity, PqzPoolIdentity::Deposit(n));
        assert_eq!(
            s.notes[0].nullifier,
            first.notes[if n == n1 { 0 } else { 1 }].nullifier
        );
        assert!(
            s.kept.is_empty() && s.unmatched.is_empty(),
            "nothing new, nothing unmatched"
        );
    }
    // the box beside the records: one note each, not two
    let both: Vec<&str> = first.kept.iter().map(|k| k.entry.as_str()).collect();
    let s = scan_all(&w, &w.hist, &both, |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!(s.notes.len(), 2);
    assert!(s.kept.is_empty(), "already kept: not sealed again");
    // LA-7 (PQP-0115's tests): the wallet restored from its mnemonic opens the first install's box
    let restored = wallet(PAYEE);
    let again = restored.pqz_pool_spend(PAYEE_UA).unwrap();
    let s = scan_all(&w, &bare, &both, |p| again.pool_scan(p)).unwrap();
    assert_eq!((s.notes.len(), s.unmatched.len()), (2, 0));
    // the balance cache's box and the pool's: neither opens the other
    let key = restored.pqz_key(0, 0).unwrap();
    let cache = key.seal_balance_cache(b"{}").unwrap();
    let s = scan_all(&w, &bare, &[&cache], |p| again.pool_scan(p));
    assert_eq!(s.err(), Some(Error::Argument), "a balance cache's box");
    assert!(key.open_balance_cache(both[0].as_bytes()).is_err());
    assert!(key.open_balance_cache(cache.as_bytes()).is_ok(), "control");
}

#[test]
fn kept_box_of_another_handle_refused() {
    let mut w = world();
    w.pay(1, 1, false);
    let full = w.payee.full_view().unwrap();
    let spent = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    let viewed = scan_all(&w, &w.hist, &[], |p| full.pool_scan(p)).unwrap();
    let (s, f) = (spent.kept[0].entry.as_str(), viewed.kept[0].entry.as_str());
    assert!(
        scan_all(&w, &w.hist, &[s], |p| w.payee.pool_scan(p)).is_ok(),
        "control: its own box"
    );
    assert!(
        scan_all(&w, &w.hist, &[f], |p| full.pool_scan(p)).is_ok(),
        "control: the full handle's own"
    );
    assert_eq!(
        scan_all(&w, &w.hist, &[f], |p| w.payee.pool_scan(p)).unwrap_err(),
        Error::Argument,
        "the full handle's box on the spend handle of one UA"
    );
    assert_eq!(
        scan_all(&w, &w.hist, &[s], |p| full.pool_scan(p)).unwrap_err(),
        Error::Argument
    );
    assert_eq!(
        scan_all(&w, &w.hist, &[s], |p| w.payer.pool_scan(p)).unwrap_err(),
        Error::Argument,
        "another UA's"
    );
    // another pool: the associated data holds chainUid and token
    let mut other = w.hist.clone();
    other.token.token = [0x99; 20];
    assert_eq!(
        scan_all(&w, &other, &[s], |p| w.payee.pool_scan(p)).unwrap_err(),
        Error::Argument,
        "another pool's"
    );
}

#[test]
fn kept_box_one_byte_off_and_over_its_bounds_refused() {
    let mut w = world();
    w.pay(1, 1, false);
    let k = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p))
        .unwrap()
        .kept[0]
        .entry
        .clone();
    let at = k.find("\"ct\":\"").unwrap() + 10;
    let mut off = k.clone().into_bytes();
    off[at] = if off[at] == b'A' { b'B' } else { b'A' };
    let off = String::from_utf8(off).unwrap();
    assert_eq!(
        scan_all(&w, &w.hist, &[&off], |p| w.payee.pool_scan(p)).unwrap_err(),
        Error::Argument,
        "one byte off"
    );
    let long = format!("{k} ");
    assert_eq!(
        scan_all(&w, &w.hist, &[&long], |p| w.payee.pool_scan(p)).unwrap_err(),
        Error::Argument,
        "over its length"
    );
    let many = vec![k.as_str(); POOL_SCAN_MAX + 1];
    assert_eq!(
        scan_all(&w, &w.hist, &many, |p| w.payee.pool_scan(p)).unwrap_err(),
        Error::Argument,
        "one entry over"
    );
    let most = vec![k.as_str(); POOL_SCAN_MAX];
    assert_eq!(
        scan_all(&w, &w.hist, &most, |p| w.payee.pool_scan(p))
            .unwrap()
            .notes
            .len(),
        1,
        "control: at the count"
    );
}

#[test]
fn kept_entry_rechecked_after_replay() {
    let mut w = world();
    let (n, i) = w.pay(1, 1, false);
    let k = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p))
        .unwrap()
        .kept[0]
        .entry
        .clone();
    let mut other = w.hist.clone();
    other.deliveries.clear();
    other.leaves.insert(i, [3; 8]);
    let s = scan_all(&w, &other, &[&k], |p| w.payee.pool_scan(p)).unwrap();
    assert!(s.notes.is_empty(), "another leaf: not used");
    assert_eq!(
        s.unmatched,
        [PqzPoolIdentity::Deposit(n)],
        "named by its key"
    );
    // the deposit record's leaf index changed, the leaf word as kept: unmatched (R2-1)
    let mut other = w.hist.clone();
    other.deliveries.clear();
    // the record names another index, whose word is this note's leaf: a replacement branch moved the deposit
    other.deposits.get_mut(&n).unwrap().leaf_index = i - 1;
    let own = other.leaves[&i];
    other.leaves.insert(i - 1, own);
    let s = scan_all(&w, &other, &[&k], |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!(
        (s.notes.len(), s.unmatched.len()),
        (0, 1),
        "another leaf index in the record"
    );
    let mut other = w.hist.clone();
    other.deliveries.clear();
    other.deposits.get_mut(&n).unwrap().commitment = [4; 8];
    let s = scan_all(&w, &other, &[&k], |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!(
        (s.notes.len(), s.unmatched.len()),
        (0, 1),
        "another commitment in the record"
    );
    let s = scan_all(&w, &w.hist, &[&k], |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!(
        (s.notes.len(), s.unmatched.len()),
        (1, 0),
        "control: the canonical words"
    );
}

#[test]
fn kept_entry_past_the_canonical_end_unmatched() {
    let mut w = world();
    let (n, i) = w.pay(1, 1, false);
    let k = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p))
        .unwrap()
        .kept[0]
        .entry
        .clone();
    let id = PqzPoolIdentity::Deposit(n);
    let own_leaf = w.hist.leaves[&i];
    let v = w.versions();
    let run = |h: &History, l: &[(u32, Elem)], d: &[(u64, PqzPoolDepositWords)]| {
        w.payee.pool_scan(&h.pages(l, d, &v, &[&k], false)).unwrap()
    };
    // the last insert gone (the deposit record kept): the leaf count at its leaf index
    let cut = {
        let mut h = w.hist.clone();
        h.next_index = u64::from(i);
        h.leaves.remove(&i);
        h.deliveries.clear();
        h
    };
    let d = cut.deposits();
    for (name, l) in [
        ("no leaf word", cut.leaves()),
        ("a zero word", [cut.leaves(), vec![(i, [0; 8])]].concat()),
        (
            "the entry's own leaf word",
            [cut.leaves(), vec![(i, own_leaf)]].concat(),
        ),
    ] {
        let s = run(&cut, &l, &d);
        assert_eq!(
            (s.notes.len(), s.unmatched.clone()),
            (0, vec![id]),
            "leaf count at it, {name}"
        );
    }
    let below = History {
        next_index: u64::from(i) - 1,
        ..cut.clone()
    };
    assert_eq!(
        run(&below, &below.leaves(), &d).unmatched,
        [id],
        "leaf count below it"
    );
    // the last deposit gone: the deposit count at its number
    let gone = w.hist.without_last_deposit();
    for h in [
        gone.clone(),
        History {
            deposit_count: gone.deposit_count - 1,
            ..gone.clone()
        },
    ] {
        let s = run(&h, &h.leaves(), &[(n, w.hist.deposits[&n])]);
        assert_eq!(
            (s.notes.len(), s.unmatched.clone()),
            (0, vec![id]),
            "deposit count at or below it"
        );
    }
    // controls: the counts above it with the canonical words, used; with the words withheld, not used and not named
    let s = run(&w.hist, &w.hist.leaves(), &w.hist.deposits());
    assert_eq!((s.notes.len(), s.unmatched.len()), (1, 0));
    let s = run(&w.hist, &[], &w.hist.deposits());
    assert_eq!(
        (s.notes.len(), s.unmatched.len()),
        (0, 0),
        "its leaf word withheld"
    );
    let s = run(&w.hist, &w.hist.leaves(), &[]);
    assert_eq!(
        (s.notes.len(), s.unmatched.len()),
        (0, 0),
        "its deposit record withheld"
    );
}

#[test]
fn entry_under_another_name_not_used_there() {
    let mut w = world();
    let (n1, _) = w.pay(1, 1, false);
    let (n2, _) = w.pay(1, 2, false);
    let first = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    let mut only2 = w.hist.clone();
    only2.deliveries.retain(|d| d.deposit_no == n2);
    // the entry of n1 handed beside n2's record: the answer names it by its sealed key, n1
    let s = scan_all(&w, &only2, &[first.kept[0].entry.as_str()], |p| {
        w.payee.pool_scan(p)
    })
    .unwrap();
    let ids: Vec<_> = s.notes.iter().map(|n| n.identity).collect();
    assert_eq!(
        ids,
        [PqzPoolIdentity::Deposit(n1), PqzPoolIdentity::Deposit(n2)]
    );
    assert_eq!(s.kept.len(), 1, "n2 newly kept");
    assert_eq!(s.kept[0].identity, PqzPoolIdentity::Deposit(n2));
}

#[test]
fn scan_answer_holds_no_secret_in_debug() {
    let mut w = world();
    w.pay(1, 1, false);
    let s = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    let dbg = format!("{:?}", s.notes);
    assert!(
        !dbg.contains(&V.to_string()),
        "Debug shows no amount: {dbg}"
    );
}

/// The kept entry is sealed: neither `ρ` nor the note's words appear in its bytes.
#[cfg(feature = "vectors")]
#[test]
fn kept_box_holds_no_clear_entry() {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use scaas_ua::facade::pqz_pool::PqzPoolDeliveryAt;
    let mut w = world();
    let (n, _) = w.pay(1, 1, false);
    let r = &w.hist.deliveries[0];
    let at = PqzPoolDeliveryAt {
        chain_uid: w.t().chain_uid,
        token: w.t().token,
        deposit_no: n,
        kem_version: 1,
        kem_ct: r.kem_ct.clone(),
        sealed_note: r.sealed_note.clone(),
        commitment: Some(w.hist.deposits[&n].commitment),
        leaf: None,
    };
    let note = w.payee.vectors_open_note(&at).unwrap();
    let rho: Vec<u8> = note.rho.iter().flat_map(|x| x.to_be_bytes()).collect();
    let s = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    let k: Value = serde_json::from_str(&s.kept[0].entry).unwrap();
    let ct = Base64UrlUnpadded::decode_vec(k["ct"].as_str().unwrap()).unwrap();
    assert!(
        !ct.windows(8).any(|x| rho.chunks(8).any(|r| r == x)),
        "no word of ρ in the box"
    );
    // two scans of one content seal under two IVs
    let s2 = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    assert_ne!(
        s.kept[0].entry, s2.kept[0].entry,
        "a fresh IV at every seal"
    );
}

/// A change delivered at the next leaf (the payer's seal, the leaf as the contract computes it) is kept under its leaf index;
/// a pending deposit's recheck is not needed for it.
#[cfg(feature = "vectors")]
#[test]
fn change_kept_under_its_leaf_index() {
    use scaas_ua::facade::pqz_pool::{MemoId, PqzPoolNote};
    let mut w = world();
    let q = w.request(1, 5);
    let rho = [11, 12, 13, 14, 15, 16, 17, 18];
    let no = 0u32; // the replayed history's deposit 0
    let hs = w.hist.hash();
    let leaf = hs.leaf(V, true, no, &hs.pre(&q.terms().a_k, &rho));
    let note = PqzPoolNote {
        v: V,
        beta: true,
        rho,
        deposit_no: no.into(),
        seed_leg: [0; 32],
    };
    let d = w
        .payer
        .vectors_seal_os(
            &q.1,
            &w.t(),
            &note,
            &leaf,
            &MemoId::Passed {
                nf: [1; 8],
                salt: [2; 16],
            },
        )
        .unwrap();
    let i = w
        .hist
        .change(leaf, (d.kem_ct, d.sealed_note, d.creator_memo));
    let s = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!(s.notes.len(), 1);
    let n = &s.notes[0];
    assert_eq!(
        (n.identity, n.position, n.deposit_no, n.beta, n.k),
        (PqzPoolIdentity::Leaf(i), Some(i), 0, true, 5)
    );
    // its label's deposit past the count: unmatched (X5-3, a pass's sealed number)
    let k = s.kept[0].entry.clone();
    let mut h = w.hist.clone();
    h.deliveries.clear();
    h.deposit_count = 0;
    let s = scan_all(&w, &h, &[&k], |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!(s.unmatched, [PqzPoolIdentity::Leaf(i)]);
}

// ------------------------------------------------------------------ the SDK's own records (A-4)

#[test]
fn record_round_trip_after_restart() {
    let w = world();
    let r = w
        .payee
        .pool_record_seal(2, &PqzPoolRecordScope::Ua, b"a role-2 attestation")
        .unwrap();
    drop(w);
    let restarted = wallet(PAYEE);
    let again = restarted.pqz_pool_spend(PAYEE_UA).unwrap();
    assert_eq!(
        &**again
            .pool_record_open(2, &PqzPoolRecordScope::Ua, &r)
            .unwrap(),
        b"a role-2 attestation"
    );
}

#[test]
fn record_refused_under_other_ua_type_or_scope() {
    let w = world();
    let t = w.t();
    let pool = PqzPoolRecordScope::Pool {
        chain_uid: t.chain_uid,
        token: t.token,
    };
    let r = w.payee.pool_record_seal(2, &pool, b"x").unwrap();
    assert!(w.payee.pool_record_open(2, &pool, &r).is_ok(), "control");
    let other = PqzPoolRecordScope::Pool {
        chain_uid: t.chain_uid,
        token: [0x77; 20],
    };
    for (name, got) in [
        ("another type", w.payee.pool_record_open(3, &pool, &r)),
        (
            "another scope",
            w.payee.pool_record_open(2, &PqzPoolRecordScope::Ua, &r),
        ),
        ("another pool", w.payee.pool_record_open(2, &other, &r)),
        ("another UA", w.payer.pool_record_open(2, &pool, &r)),
        (
            "another tier",
            w.payee.full_view().unwrap().pool_record_open(2, &pool, &r),
        ),
    ] {
        assert_eq!(got.unwrap_err(), Error::Argument, "{name}");
    }
    assert_eq!(
        w.payee
            .pool_record_seal(
                2,
                &pool,
                &vec![0; scaas_ua::facade::pqz_pool::POOL_RECORD_MAX + 1]
            )
            .unwrap_err(),
        Error::Argument
    );
}

#[test]
fn entry_and_record_never_cross() {
    let mut w = world();
    w.pay(1, 1, false);
    let t = w.t();
    let pool = PqzPoolRecordScope::Pool {
        chain_uid: t.chain_uid,
        token: t.token,
    };
    let k = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p))
        .unwrap()
        .kept[0]
        .entry
        .clone();
    for kind in 0..=255u8 {
        assert!(
            w.payee.pool_record_open(kind, &pool, &k).is_err(),
            "an entry refused by the record call"
        );
    }
    // a record of an entry's plaintext length has an entry's form length: refused by the associated data, not the length
    let r = w.payee.pool_record_seal(1, &pool, &[0; 194]).unwrap();
    assert_eq!(r.len(), scaas_ua::facade::pqz_pool::POOL_ENTRY_LEN);
    assert_eq!(
        scan_all(&w, &w.hist, &[&r], |p| w.payee.pool_scan(p)).unwrap_err(),
        Error::Argument,
        "a record refused as an entry"
    );
}

/// A deposit's delivery kept while pending (leaf index 2^32 − 1) is not re-keyed when its step 2 lands: the scan finds it at its
/// leaf through the deposit record and returns it sealed again with that leaf index, under the same key.
#[cfg(feature = "vectors")]
#[test]
fn pending_entry_sealed_again_once_landed() {
    use scaas_ua::facade::pqz_pool::{PqzPoolDeliveryAt, PqzPoolEntry, POOL_ENTRY_REOPENABLE};
    let mut w = world();
    let (n, i) = w.pay(1, 1, false);
    let r = w.hist.deliveries[0].clone();
    let at = PqzPoolDeliveryAt {
        chain_uid: w.t().chain_uid,
        token: w.t().token,
        deposit_no: n,
        kem_version: 1,
        kem_ct: r.kem_ct,
        sealed_note: r.sealed_note,
        commitment: Some(w.hist.deposits[&n].commitment),
        leaf: None,
    };
    let o = w.payee.vectors_open_note(&at).unwrap();
    let pending = PqzPoolEntry {
        mark: POOL_ENTRY_REOPENABLE,
        by_deposit: true,
        deposit_no: n,
        leaf_index: u32::MAX,
        version: 1,
        k: 1,
        v: o.v,
        beta: o.beta,
        rho: o.rho,
        seed_leg: o.seed_leg,
        other: false,
        word: [0; 8],
    };
    let k = w.payee.vectors_keep_entry(&w.t(), &pending).unwrap();
    let mut bare = w.hist.clone();
    bare.deliveries.clear();
    let s = scan_all(&w, &bare, &[&k], |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!((s.notes.len(), s.notes[0].position), (1, Some(i)));
    assert_eq!(s.kept.len(), 1, "sealed again");
    assert_eq!(
        s.kept[0].identity,
        PqzPoolIdentity::Deposit(n),
        "the same key"
    );
    let again = scan_all(&w, &bare, &[&s.kept[0].entry], |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!(
        (again.notes.len(), again.kept.len()),
        (1, 0),
        "the landed entry: used, nothing to seal"
    );
    // an entry that names another leaf index than the record's: unmatched
    let moved = PqzPoolEntry {
        leaf_index: i - 1,
        ..pending
    };
    let k = w.payee.vectors_keep_entry(&w.t(), &moved).unwrap();
    let s = scan_all(&w, &bare, &[&k], |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!(s.unmatched, [PqzPoolIdentity::Deposit(n)]);
}

/// P-4: two hidden deposits to one payee wait for their step 2 at once, both records naming the leaf index 2^32 − 1. Each is kept
/// under its own deposit number, and that entry alone finds its note once its step 2 landed, in either order, under the same key.
#[cfg(feature = "vectors")]
#[test]
fn two_pending_deposits_kept_apart() {
    use scaas_ua::facade::pqz_pool::{MemoId, PqzPoolNote};
    let mut w = world();
    let hs = w.hist.hash();
    let mut sent = vec![];
    for k in [1u32, 2] {
        let q = w.request(1, k);
        let (v, rho) = (V + u64::from(k), [u64::from(k); 8]);
        let p = hs.pre(&q.terms().a_k, &rho);
        let c = hs.commit(&p, false);
        let no = w.hist.deposit(c, HISTORY_PENDING, 1);
        let note = PqzPoolNote {
            v,
            beta: false,
            rho,
            deposit_no: no,
            seed_leg: [0; 32],
        };
        let memo = MemoId::Deposit([k as u8; 16]);
        let d = w.payer.vectors_seal_os(&q.1, &w.t(), &note, &c, &memo);
        let d = d.unwrap();
        w.hist
            .deliver(HISTORY_PENDING, no, d.kem_ct, d.sealed_note, d.creator_memo);
        sent.push((no, v, hs.leaf(v, false, u32::try_from(no).unwrap(), &p)));
    }
    let s = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    let ids: Vec<_> = sent.iter().map(|x| PqzPoolIdentity::Deposit(x.0)).collect();
    let notes = |s: &PqzPoolScanned| -> Vec<_> {
        let n = s.notes.iter();
        n.map(|n| (n.identity, n.position, n.v)).collect()
    };
    assert_eq!(
        notes(&s),
        [(ids[0], None, sent[0].1), (ids[1], None, sent[1].1)],
        "both pending"
    );
    let kept: Vec<_> = s.kept.iter().map(|k| k.identity).collect();
    assert_eq!(kept, ids, "one entry each, by its deposit number");
    // the second completes first; the records are withheld, so the entries alone are read
    w.hist.deliveries.clear();
    let entries: Vec<&str> = s.kept.iter().map(|k| k.entry.as_str()).collect();
    let mut at = [None; 2];
    for j in [1, 0] {
        let i = w.hist.push_leaf(sent[j].2);
        w.hist.land(sent[j].0, i);
        at[j] = Some(i);
        let s = scan_all(&w, &w.hist, &entries, |p| w.payee.pool_scan(p)).unwrap();
        assert_eq!(
            notes(&s),
            [(ids[0], at[0], sent[0].1), (ids[1], at[1], sent[1].1)],
            "after step 2 of {}",
            sent[j].0
        );
        assert!(s.unmatched.is_empty());
        let landed: Vec<_> = (0..2)
            .filter(|x| at[*x].is_some())
            .map(|x| ids[x])
            .collect();
        let again: Vec<_> = s.kept.iter().map(|k| k.identity).collect();
        assert_eq!(again, landed, "sealed again with its leaf, the same key");
    }
    assert!(at[0] > at[1], "control: landed in the other order");
}

/// A-4: the associated data of a record, one row per type and per scope, and of a kept entry, as bytes written out here. Each is
/// opened by AES-256-GCM alone, under the handle's box key; one row's data opens no other's.
#[cfg(feature = "vectors")]
#[test]
fn record_associated_data_known_answers() {
    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
    use base64ct::{Base64UrlUnpadded, Encoding};
    use scaas_ua::facade::pqz_pool::{Branch, Line, Out};
    let mut w = world();
    w.pay(1, 1, false);
    let t = w.t();
    let line = Line::BoxKey {
        branch: Branch::Pool,
        ua: PAYEE_UA,
    };
    let Out::Bytes(key) = w.payee.vectors_derive(t.set, &line).unwrap() else {
        panic!("a key")
    };
    let open = |s: &str, aad: &str| -> Option<Vec<u8>> {
        let v: Value = serde_json::from_str(s).unwrap();
        let b = |k: &str| Base64UrlUnpadded::decode_vec(v[k].as_str().unwrap()).unwrap();
        let iv: [u8; 12] = b("iv").try_into().unwrap();
        let (msg, aad) = (&b("ct")[..], &hex::decode(aad).unwrap()[..]);
        Aes256Gcm::new_from_slice(&key)
            .unwrap()
            .decrypt(&Nonce::from(iv), Payload { msg, aad })
            .ok()
    };
    let pool = format!("{}{}", hex::encode(t.chain_uid), hex::encode(t.token));
    let scope = PqzPoolRecordScope::Pool {
        chain_uid: t.chain_uid,
        token: t.token,
    };
    // "pqz-pool-record", the type, the scope's byte, the pool
    let rows = [
        (
            0,
            PqzPoolRecordScope::Ua,
            "70717a2d706f6f6c2d7265636f72640000".to_string(),
        ),
        (
            2,
            PqzPoolRecordScope::Ua,
            "70717a2d706f6f6c2d7265636f72640200".to_string(),
        ),
        (
            255,
            PqzPoolRecordScope::Ua,
            "70717a2d706f6f6c2d7265636f7264ff00".to_string(),
        ),
        (
            0,
            scope,
            format!("70717a2d706f6f6c2d7265636f72640001{pool}"),
        ),
        (
            2,
            scope,
            format!("70717a2d706f6f6c2d7265636f72640201{pool}"),
        ),
        (
            255,
            scope,
            format!("70717a2d706f6f6c2d7265636f7264ff01{pool}"),
        ),
    ];
    for (i, (kind, scope, _)) in rows.iter().enumerate() {
        // the index of the caller's store has its own call
        let r = match *kind {
            255 => w.payee.pool_index_seal(scope, b"a record").unwrap(),
            kind => w.payee.pool_record_seal(kind, scope, b"a record").unwrap(),
        };
        for (j, (_, _, aad)) in rows.iter().enumerate() {
            let want = (i == j).then(|| b"a record".to_vec());
            assert_eq!(open(&r, aad), want, "record {i} under row {j}");
        }
    }
    // "pqz-pool-box", the pool
    let s = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    let aad = format!("70717a2d706f6f6c2d626f78{pool}");
    assert!(open(&s.kept[0].entry, &aad).is_some(), "a kept entry");
}
