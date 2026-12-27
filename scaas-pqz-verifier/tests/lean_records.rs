// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 5 (VS-0011, VS-0023): the durable record store and the key claims, each rule on two handles of one store, as two
//! endpoints of one signer hold it.

use std::path::PathBuf;
use std::sync::Arc;

use alloy::primitives::B256;
use scaas_pqz_verifier::lean::Encoding;
use scaas_pqz_verifier::records::{Claim, Record, RecordStore, Sqlite};

const ID: B256 = B256::repeat_byte(0x1d);
const KEEP: u64 = 86_400;
const NOW: u64 = 1_800_000_000;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("pqzv-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
    fn open(&self) -> Sqlite {
        Sqlite::open(&self.0.join("records.sqlite"))
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn pending(encoding: Encoding, until: u64) -> Record {
    Record {
        encoding,
        until,
        result: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_if_absent_one_winner() {
    let d = Dir::new("winner");
    let (a, b) = (Arc::new(d.open()), Arc::new(d.open()));
    let create = |s: Arc<Sqlite>, i| async move { s.create(&ID, Encoding::Json, NOW + i).await };
    let r = race(16, create, [&a, &b]).await;
    assert_eq!(r.iter().filter(|x| x.is_none()).count(), 1, "one creator");
    // everyone else is given the one record it made
    let kept = a.get(&ID).await.unwrap().unwrap();
    assert!(r.iter().flatten().all(|x| *x == kept));
}

/// `n` calls on the two handles in turn, all at once.
async fn race<T: Send + 'static, F>(
    n: u64,
    call: impl Fn(Arc<Sqlite>, u64) -> F,
    s: [&Arc<Sqlite>; 2],
) -> Vec<T>
where
    F: std::future::Future<Output = anyhow::Result<T>> + Send + 'static,
{
    let mut set = tokio::task::JoinSet::new();
    for i in 0..n {
        set.spawn(call(s[i as usize % 2].clone(), i));
    }
    let r = set.join_all().await;
    r.into_iter().map(Result::unwrap).collect()
}

#[tokio::test]
async fn final_once_second_finalise_refused() {
    let d = Dir::new("final-once");
    let (a, b) = (d.open(), d.open());
    assert!(!a.finalise(&ID, b"none").await.unwrap(), "no such record");
    a.create(&ID, Encoding::Json, NOW).await.unwrap();
    assert!(a.finalise(&ID, b"first").await.unwrap());
    assert!(!b.finalise(&ID, b"second").await.unwrap());
}

#[tokio::test]
async fn final_record_never_changes() {
    let d = Dir::new("never-changes");
    let (a, b) = (d.open(), d.open());
    a.create(&ID, Encoding::Json, NOW).await.unwrap();
    a.finalise(&ID, b"first").await.unwrap();
    let kept = b.get(&ID).await.unwrap().unwrap();
    assert_eq!(kept.result.as_deref(), Some(&b"first"[..]));
    b.finalise(&ID, b"second").await.unwrap();
    let again = b.create(&ID, Encoding::Abi, NOW + 9).await.unwrap();
    assert_eq!(again, Some(kept.clone()));
    assert_eq!(a.get(&ID).await.unwrap(), Some(kept));
}

#[tokio::test]
async fn record_keeps_its_creators_encoding() {
    let d = Dir::new("encoding");
    let (a, b) = (d.open(), d.open());
    a.create(&ID, Encoding::Abi, NOW).await.unwrap();
    let r = b.create(&ID, Encoding::Json, NOW).await.unwrap();
    assert_eq!(r, Some(pending(Encoding::Abi, NOW)));
}

#[tokio::test]
async fn survives_a_reopen() {
    let d = Dir::new("reopen");
    let a = d.open();
    a.create(&ID, Encoding::Abi, NOW).await.unwrap();
    a.finalise(&ID, b"result").await.unwrap();
    a.add_destination(&ID, "box").await.unwrap();
    a.mark("box", "row", NOW).await.unwrap();
    a.close().await;
    let b = d.open();
    let r = b.get(&ID).await.unwrap().unwrap();
    assert_eq!(
        (r.encoding, r.result.as_deref()),
        (Encoding::Abi, Some(&b"result"[..]))
    );
    assert!(b.marked("box", "row").await.unwrap());
    let l = b.outstanding().await.unwrap();
    assert_eq!(
        (l.len(), &*l[0].destination, &l[0].result[..]),
        (1, "box", &b"result"[..])
    );
}

/// VS-0031, VS-0034: a destination is durable once added, given only when the record is final, and once.
#[tokio::test]
async fn destination_outstanding_until_delivered() {
    let d = Dir::new("destinations");
    let (a, b) = (d.open(), d.open());
    a.create(&ID, Encoding::Json, NOW).await.unwrap();
    a.add_destination(&ID, "one").await.unwrap();
    assert!(b.outstanding().await.unwrap().is_empty(), "still pending");
    a.finalise(&ID, b"r").await.unwrap();
    b.add_destination(&ID, "two").await.unwrap(); // a repeat from another store, after the end
    assert_eq!(a.outstanding().await.unwrap().len(), 2);
    b.delivered(&ID, "one").await.unwrap();
    a.add_destination(&ID, "one").await.unwrap();
    let l = a.outstanding().await.unwrap();
    assert_eq!((l.len(), &*l[0].destination), (1, "two"));
}

/// `until` is `max(verdictValidUntil, expiresAt)`, whichever is later; the caller gives it.
#[tokio::test]
async fn retention_ends_then_unknown() {
    let d = Dir::new("retention");
    let (a, b) = (d.open(), d.open());
    a.create(&ID, Encoding::Json, NOW).await.unwrap();
    a.finalise(&ID, b"r").await.unwrap();
    a.add_destination(&ID, "box").await.unwrap();
    b.expire(NOW + KEEP - 1, KEEP).await.unwrap();
    assert!(a.get(&ID).await.unwrap().is_some());
    b.expire(NOW + KEEP, KEEP).await.unwrap();
    assert_eq!(a.get(&ID).await.unwrap(), None);
    assert!(a.outstanding().await.unwrap().is_empty());
    // a clock before the retention's length deletes nothing
    a.create(&ID, Encoding::Json, 1).await.unwrap();
    a.finalise(&ID, b"r").await.unwrap();
    a.expire(KEEP / 2, KEEP).await.unwrap();
    assert!(a.get(&ID).await.unwrap().is_some());
}

/// R30-5: a pending record outlives nothing but its own bound; the store names it, another endpoint ends it, and it is kept from there.
#[tokio::test]
async fn pending_past_its_bound_finalised_verifier_fault_by_another_handle() {
    let d = Dir::new("pending");
    let (a, b) = (d.open(), d.open());
    a.create(&ID, Encoding::Abi, NOW).await.unwrap();
    assert!(b.overdue(NOW - 1).await.unwrap().is_empty());
    b.expire(NOW + 2 * KEEP, KEEP).await.unwrap();
    assert!(
        a.get(&ID).await.unwrap().is_some(),
        "pending: never deleted"
    );
    assert_eq!(b.overdue(NOW).await.unwrap(), [(ID, Encoding::Abi)]);
    assert!(b.finalise(&ID, b"VERIFIER_FAULT").await.unwrap());
    assert!(!a.finalise(&ID, b"a late answer").await.unwrap());
    assert!(a.overdue(NOW).await.unwrap().is_empty());
    a.expire(NOW + KEEP - 1, KEEP).await.unwrap();
    let r = a.get(&ID).await.unwrap().unwrap();
    assert_eq!(r.result.as_deref(), Some(&b"VERIFIER_FAULT"[..]));
}

const KEY: B256 = B256::repeat_byte(0x4b);
const A: B256 = B256::repeat_byte(0xa1);
const B: B256 = B256::repeat_byte(0xb2);

#[tokio::test]
async fn claim_or_compare_second_ua_refused() {
    let d = Dir::new("claim-ua");
    let (a, b) = (d.open(), d.open());
    assert_eq!(a.claim(&KEY, &A, 0, 9).await.unwrap(), Claim::Held);
    assert_eq!(b.claim(&KEY, &A, 0, 9).await.unwrap(), Claim::Held);
    assert_eq!(
        b.claim(&KEY, &B, 0, 9).await.unwrap(),
        Claim::Elsewhere(A, 0)
    );
    assert_eq!(
        a.claim(&KEY, &A, 0, 9).await.unwrap(),
        Claim::Held,
        "still the first"
    );
}

#[tokio::test]
async fn claim_or_compare_across_a_reopen() {
    let d = Dir::new("claim-reopen");
    let a = d.open();
    a.claim(&KEY, &A, u64::MAX, 9).await.unwrap();
    // no retention ends a claim
    a.expire(NOW + 100 * KEEP, 0).await.unwrap();
    a.close().await;
    let b = d.open();
    assert_eq!(
        b.claim(&KEY, &B, 0, 9).await.unwrap(),
        Claim::Elsewhere(A, u64::MAX)
    );
}

#[tokio::test]
async fn claim_or_compare_second_version_refused() {
    let d = Dir::new("claim-version");
    let (a, b) = (d.open(), d.open());
    a.claim(&KEY, &A, 1, 9).await.unwrap();
    assert_eq!(
        b.claim(&KEY, &A, 2, 9).await.unwrap(),
        Claim::Elsewhere(A, 1)
    );
}

/// R30-2.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_claim_store_refuses_a_new_key_and_passes_a_claimed_one() {
    let d = Dir::new("claim-full");
    let a = d.open();
    a.claim(&KEY, &A, 0, 2).await.unwrap();
    let (a, b) = (Arc::new(a), Arc::new(d.open()));
    let claim =
        |s: Arc<Sqlite>, i| async move { s.claim(&B256::repeat_byte(i as u8), &B, 0, 2).await };
    let r = race(8, claim, [&a, &b]).await;
    let held = r.iter().filter(|c| **c == Claim::Held).count();
    let full = r.iter().filter(|c| **c == Claim::Full).count();
    assert_eq!((held, full), (1, 7), "one place left");
    drop((a, b));
    let c = d.open();
    assert_eq!(
        c.claim(&B256::repeat_byte(99), &B, 0, 2).await.unwrap(),
        Claim::Full
    );
    assert_eq!(c.claim(&KEY, &A, 0, 2).await.unwrap(), Claim::Held);
    assert_eq!(
        c.claim(&KEY, &B, 0, 2).await.unwrap(),
        Claim::Elsewhere(A, 0)
    );
}

/// R27-2: the mark ends with the window a row could still be admitted in.
#[tokio::test]
async fn processed_mark_gone_after_request_max_secs() {
    let d = Dir::new("marks");
    let (a, b) = (d.open(), d.open());
    assert!(a.mark("box", "row", NOW + 600).await.unwrap());
    assert!(
        !b.mark("box", "row", NOW + 900).await.unwrap(),
        "marked once"
    );
    assert!(!b.marked("other", "row").await.unwrap(), "per store");
    b.expire(NOW + 599, KEEP).await.unwrap();
    assert!(a.marked("box", "row").await.unwrap());
    b.expire(NOW + 600, KEEP).await.unwrap();
    assert!(!a.marked("box", "row").await.unwrap());
}
