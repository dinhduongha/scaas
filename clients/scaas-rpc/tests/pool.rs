// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T3: failover (CLI-RPC-0004), agreement (CLI-RPC-0005) and the decryption rule (CLI-RPC-0006) over fake endpoints given by
//! index: no network. Time is real and short (a pool deadline is `web-time`'s clock, which a paused tokio clock does not move).
//! Each refusal has its positive control beside it.
use scaas_rpc::pool::{Agreed, BlockChoice, Pool, Probe, ReadAt, ReadError, Source};
use scaas_rpc::{
    Class, Endpoint, EndpointFailure, FailureKind, NodeList, Policy, Purpose, RpcError,
};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;
use web_time::{Duration, Instant};

/// One fake endpoint.
#[derive(Clone)]
struct Ep {
    /// `None`: the identity is unreadable
    same: Option<bool>,
    head: Option<u64>,
    /// the number it names for an agreed read; `None`: it fails
    name: Option<u64>,
    /// it holds headers up to here (a header above is its failure)
    tip: u64,
    /// its header hash at `n` is `(fork, n)`
    fork: u8,
    /// after this many header reads its hash moves (a reorg)
    reorg_after: Option<usize>,
    /// each request takes this long (bounded by the read's deadline, as the transport bounds it)
    delay_ms: u64,
}

fn ep(head: u64) -> Ep {
    Ep {
        same: Some(true),
        head: Some(head),
        name: Some(head),
        tip: head,
        fork: 0,
        reorg_after: None,
        delay_ms: 0,
    }
}

struct Fake {
    eps: Vec<Ep>,
    /// every probe request and every read, per endpoint
    reqs: Vec<AtomicUsize>,
    identity: Vec<AtomicUsize>,
    headers: Vec<AtomicUsize>,
}

impl Fake {
    fn new(eps: Vec<Ep>) -> Arc<Self> {
        let z = |n: usize| (0..n).map(|_| AtomicUsize::new(0)).collect();
        Arc::new(Self {
            reqs: z(eps.len()),
            identity: z(eps.len()),
            headers: z(eps.len()),
            eps,
        })
    }
    fn total(&self) -> usize {
        (0..self.eps.len()).map(|i| self.reqs[i].load(SeqCst)).sum()
    }
    async fn wait(&self, i: usize, deadline: Option<Instant>) -> Result<(), EndpointFailure> {
        self.reqs[i].fetch_add(1, SeqCst);
        let d = Duration::from_millis(self.eps[i].delay_ms);
        let left = deadline.map(|x| x.saturating_duration_since(Instant::now()));
        if let Some(l) = left.filter(|l| *l < d) {
            tokio::time::sleep(std::time::Duration::from_millis(l.as_millis() as u64)).await;
            return Err(EndpointFailure::new(i, FailureKind::Timeout, "deadline"));
        }
        if !d.is_zero() {
            tokio::time::sleep(std::time::Duration::from_millis(self.eps[i].delay_ms)).await;
        }
        Ok(())
    }
}

fn fail(i: usize) -> EndpointFailure {
    EndpointFailure::new(i, FailureKind::Transport, "down")
}

impl Probe for Fake {
    type Hash = (u8, u64);
    async fn same_chain(&self, i: usize, d: Option<Instant>) -> Result<bool, EndpointFailure> {
        self.identity[i].fetch_add(1, SeqCst);
        self.wait(i, d).await?;
        self.eps[i].same.ok_or_else(|| fail(i))
    }
    async fn head(&self, i: usize, d: Option<Instant>) -> Result<u64, EndpointFailure> {
        self.wait(i, d).await?;
        self.eps[i].head.ok_or_else(|| fail(i))
    }
    async fn named(
        &self,
        i: usize,
        _c: BlockChoice,
        d: Option<Instant>,
    ) -> Result<u64, EndpointFailure> {
        self.wait(i, d).await?;
        self.eps[i].name.ok_or_else(|| fail(i))
    }
    async fn header(
        &self,
        i: usize,
        n: u64,
        d: Option<Instant>,
    ) -> Result<(u8, u64), EndpointFailure> {
        self.wait(i, d).await?;
        let k = self.headers[i].fetch_add(1, SeqCst);
        let e = &self.eps[i];
        if n > e.tip {
            return Err(EndpointFailure::new(
                i,
                FailureKind::Transport,
                "header not found",
            ));
        }
        let moved = e.reorg_after.is_some_and(|r| k >= r);
        Ok((if moved { e.fork + 100 } else { e.fork }, n))
    }
}

fn list_of(classes: &[Class], policy: Policy, read_timeout_ms: u64) -> NodeList {
    let e = classes
        .iter()
        .enumerate()
        .map(|(i, c)| Endpoint::new(&format!("http://e{i}.example"), *c, None, None).unwrap())
        .collect();
    // T13 S6: a request's timeout below the read's deadline (the fakes do not read it)
    NodeList::new(e, policy, read_timeout_ms / 2, 5_000, read_timeout_ms).unwrap()
}
fn named(n: usize, policy: Policy) -> Pool {
    Pool::new(&list_of(&vec![Class::Named; n], policy, 5_000), true)
}

/// One fake read's future.
type ReadFut = std::pin::Pin<Box<dyn std::future::Future<Output = Result<u64, ReadError>> + Send>>;

/// A read whose answer is `answers[i]` (a value, a revert with data `[i]`, or a failure), counted as a request.
#[derive(Clone, Copy, Debug)]
enum A {
    V(u64),
    Rev,
    Down,
    /// never answers
    Hung,
    /// a revert without data, with this reason
    Bare(&'static str),
}

fn read(fake: &Arc<Fake>, answers: Vec<A>) -> impl Fn(usize) -> ReadFut {
    let fake = fake.clone();
    move |i| {
        let (fake, a) = (fake.clone(), answers[i]);
        Box::pin(async move {
            fake.reqs[i].fetch_add(1, SeqCst);
            match a {
                A::V(v) => Ok(v),
                A::Rev => Err(ReadError::Revert {
                    data: vec![i as u8],
                    reason: "reverted".into(),
                }),
                A::Down => Err(ReadError::Failure(fail(i))),
                A::Hung => futures::future::pending().await,
                A::Bare(r) => Err(ReadError::Revert {
                    data: vec![],
                    reason: r.into(),
                }),
            }
        })
    }
}

/// A pinned read for `agree`: endpoint `i` answers `answers[i]` at every block (`V(x)` reads as `x * 1000 + number` when
/// `by_block`), after its delay.
fn at(fake: &Arc<Fake>, answers: Vec<A>, by_block: bool) -> impl Fn(ReadAt<(u8, u64)>) -> ReadFut {
    let fake = fake.clone();
    move |p: ReadAt<(u8, u64)>| {
        let (fake, a) = (fake.clone(), answers[p.endpoint]);
        Box::pin(async move {
            fake.wait(p.endpoint, p.deadline).await?;
            match a {
                A::V(v) => Ok(if by_block { v * 1000 + p.number } else { v }),
                A::Rev => Err(ReadError::Revert {
                    data: vec![7],
                    reason: "reverted".into(),
                }),
                A::Down => Err(ReadError::Failure(fail(p.endpoint))),
                A::Hung => futures::future::pending().await,
                A::Bare(r) => Err(ReadError::Revert {
                    data: vec![],
                    reason: r.into(),
                }),
            }
        })
    }
}

// ---------------------------------------------------------------- failover

#[tokio::test]
async fn the_first_answer_wins() {
    let f = Fake::new(vec![ep(10), ep(10), ep(10)]);
    let a = named(3, Policy::Failover)
        .failover(
            &*f,
            Purpose::Plain,
            read(&f, vec![A::V(1), A::V(2), A::V(3)]),
        )
        .await
        .unwrap();
    assert_eq!((a.value, a.endpoint), (1, 0));
    assert_eq!(
        (f.reqs[1].load(SeqCst), f.reqs[2].load(SeqCst)),
        (0, 0),
        "the others are never asked"
    );
}

#[tokio::test]
async fn a_transport_failure_moves_on() {
    let f = Fake::new(vec![ep(10), ep(10)]);
    let a = named(2, Policy::Failover)
        .failover(&*f, Purpose::Plain, read(&f, vec![A::Down, A::V(2)]))
        .await
        .unwrap();
    assert_eq!((a.value, a.endpoint), (2, 1));
}

#[tokio::test]
async fn a_revert_from_the_first_is_final() {
    let f = Fake::new(vec![ep(10), ep(10)]);
    let e = named(2, Policy::Failover)
        .failover(&*f, Purpose::Plain, read(&f, vec![A::Rev, A::V(2)]))
        .await
        .unwrap_err();
    assert_eq!(
        e,
        RpcError::Revert {
            endpoint: 0,
            data: vec![0],
            reason: "reverted".into()
        }
    );
    assert_eq!(
        f.reqs[1].load(SeqCst),
        0,
        "the next endpoint is never asked after a revert"
    );
}

#[tokio::test]
async fn a_revert_from_a_later_endpoint_moves_on_and_keeps_its_data() {
    let f = Fake::new(vec![ep(10), ep(10), ep(10)]);
    let p = named(3, Policy::Failover);
    let a = p
        .failover(
            &*f,
            Purpose::Plain,
            read(&f, vec![A::Down, A::Rev, A::V(3)]),
        )
        .await
        .unwrap();
    assert_eq!(
        (a.value, a.endpoint),
        (3, 2),
        "the revert of endpoint 1 decides nothing"
    );
    let e = p
        .failover(
            &*f,
            Purpose::Plain,
            read(&f, vec![A::Down, A::Rev, A::Down]),
        )
        .await
        .unwrap_err();
    match e {
        RpcError::EndpointAllFailed {
            last,
            failover_revert,
        } => {
            assert_eq!(failover_revert, Some(vec![1]), "its data is kept");
            assert_eq!(last.unwrap().endpoint, 2);
        }
        e => panic!("{e:?}"),
    }
}

#[tokio::test]
async fn a_later_endpoint_behind_the_head_is_skipped() {
    let f = Fake::new(vec![ep(100), ep(90), ep(100), ep(200)]);
    let p = named(4, Policy::Failover);
    p.saw_block(100);
    let a = p
        .failover(
            &*f,
            Purpose::Plain,
            read(&f, vec![A::Down, A::V(2), A::V(3), A::V(4)]),
        )
        .await
        .unwrap();
    assert_eq!(a.endpoint, 2, "endpoint 1 at 90 is behind 100");
    assert_eq!(
        f.reqs[1].load(SeqCst),
        2,
        "its identity and head only, no read"
    );
    let a = p
        .failover(
            &*f,
            Purpose::Plain,
            read(&f, vec![A::Down, A::Down, A::Down, A::V(4)]),
        )
        .await
        .unwrap();
    assert_eq!(a.endpoint, 3, "control: at or above the head");
    assert_eq!(p.seen_head(), 100, "a later endpoint's head raises nothing");
    let g = Fake::new(vec![ep(100), ep(100)]);
    assert_eq!(
        p.failover(
            &*g,
            Purpose::Plain,
            read(&g, vec![A::Down, A::V(2), A::V(0), A::V(0)])
        )
        .await
        .unwrap()
        .endpoint,
        1,
        "control: at the head"
    );
}

#[tokio::test]
async fn a_wrong_chain_endpoint_is_dropped_for_good() {
    let mut other = ep(10);
    other.same = Some(false);
    let f = Fake::new(vec![ep(10), other, ep(10)]);
    let p = named(3, Policy::Failover);
    for _ in 0..3 {
        assert_eq!(
            p.failover(
                &*f,
                Purpose::Plain,
                read(&f, vec![A::Down, A::V(2), A::V(3)])
            )
            .await
            .unwrap()
            .endpoint,
            2
        );
    }
    assert_eq!(f.identity[1].load(SeqCst), 1, "checked once");
    assert_eq!(f.reqs[1].load(SeqCst), 1, "never read");
    assert_eq!(p.identity_of(1), Some(false));
}

#[tokio::test]
async fn the_first_endpoint_is_identity_checked_too() {
    let mut other = ep(10);
    other.same = Some(false);
    let f = Fake::new(vec![other, ep(10)]);
    let a = named(2, Policy::Failover)
        .failover(&*f, Purpose::Plain, read(&f, vec![A::V(1), A::V(2)]))
        .await
        .unwrap();
    assert_eq!(a.endpoint, 1, "endpoint 0 is another chain");
    let g = Fake::new(vec![ep(10), ep(10)]);
    assert_eq!(
        named(2, Policy::Failover)
            .failover(&*g, Purpose::Plain, read(&g, vec![A::V(1), A::V(2)]))
            .await
            .unwrap()
            .endpoint,
        0,
        "control"
    );
    assert_eq!(g.identity[0].load(SeqCst), 1, "and it was checked");
}

#[tokio::test]
async fn an_unreadable_identity_is_asked_again() {
    let mut mute = ep(10);
    mute.same = None;
    let f = Fake::new(vec![ep(10), mute, ep(10)]);
    let p = named(3, Policy::Failover);
    for _ in 0..2 {
        assert_eq!(
            p.failover(
                &*f,
                Purpose::Plain,
                read(&f, vec![A::Down, A::V(2), A::V(3)])
            )
            .await
            .unwrap()
            .endpoint,
            2
        );
    }
    assert_eq!(f.identity[1].load(SeqCst), 2, "asked again, not kept");
    assert_eq!(p.identity_of(1), None);
}

#[tokio::test]
async fn failover_answers_are_counted() {
    let total = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let l = list_of(&[Class::Named, Class::Named], Policy::Failover, 5_000);
    let (p, q) = (
        Pool::shared(&l, true, Default::default(), total.clone()),
        Pool::shared(&l, true, Default::default(), total.clone()),
    );
    let f = Fake::new(vec![ep(10), ep(10)]);
    p.failover(&*f, Purpose::Plain, read(&f, vec![A::V(1), A::V(2)]))
        .await
        .unwrap();
    assert_eq!(
        p.failover_answers(),
        0,
        "control: the first endpoint's answer is not counted"
    );
    p.failover(&*f, Purpose::Plain, read(&f, vec![A::Down, A::V(2)]))
        .await
        .unwrap();
    assert_eq!(
        (
            p.failover_answers(),
            q.failover_answers(),
            total.load(SeqCst)
        ),
        (1, 0, 1),
        "per pool, and in the shared total"
    );
}

#[tokio::test]
async fn all_failing_is_all_failed_with_the_last() {
    let mut behind = ep(5);
    behind.head = Some(5);
    let f = Fake::new(vec![ep(10), ep(10), behind]);
    let p = named(3, Policy::Failover);
    p.saw_block(10);
    match p
        .failover(
            &*f,
            Purpose::Plain,
            read(&f, vec![A::Down, A::Down, A::V(3)]),
        )
        .await
        .unwrap_err()
    {
        RpcError::EndpointAllFailed {
            last: Some(l),
            failover_revert: None,
        } => assert_eq!((l.endpoint, l.kind), (2, FailureKind::BehindHead)),
        e => panic!("{e:?}"),
    }
}

#[tokio::test]
async fn answers_are_never_mixed() {
    // a read of two requests: endpoint 0 answers the first and fails the second; the whole read runs again on endpoint 1
    let f = Fake::new(vec![ep(10), ep(10)]);
    let parts = |i: usize| async move {
        let first = 10 * (i as u64 + 1);
        if i == 0 {
            return Err(ReadError::Failure(fail(0)));
        }
        Ok((first, first + 1))
    };
    let a = named(2, Policy::Failover)
        .failover(&*f, Purpose::Plain, parts)
        .await
        .unwrap();
    assert_eq!(
        (a.value, a.endpoint),
        ((20, 21), 1),
        "both parts from endpoint 1"
    );
}

// ---------------------------------------------------------------- agreement

async fn agree(
    p: &Pool,
    f: &Arc<Fake>,
    answers: Vec<A>,
) -> Result<Agreed<u64, (u8, u64)>, RpcError> {
    p.agree(
        &**f,
        BlockChoice::Depth(1),
        Purpose::Plain,
        at(f, answers, false),
    )
    .await
}

#[tokio::test]
async fn three_honest_agree() {
    let f = Fake::new(vec![ep(100); 3]);
    let a = agree(&named(3, Policy::StrictMajority), &f, vec![A::V(5); 3])
        .await
        .unwrap();
    assert_eq!(
        (a.value, a.number, a.hash, a.highest_named),
        (5, 100, (0, 100), 100)
    );
    assert!(a.members.len() >= 2);
}

#[tokio::test]
async fn one_liar_is_outvoted() {
    let f = Fake::new(vec![ep(100); 3]);
    let a = agree(
        &named(3, Policy::StrictMajority),
        &f,
        vec![A::V(5), A::V(6), A::V(5)],
    )
    .await
    .unwrap();
    assert_eq!((a.value, a.members), (5, vec![0, 2]));
}

#[tokio::test]
async fn two_lie_on_different_words_is_no_majority() {
    // answers are whole values: (word 1, word 2); a field-by-field majority would make (1, 1)
    let f = Fake::new(vec![ep(100); 3]);
    let words = [(1u64, 1u64), (9, 1), (1, 9)];
    let r = named(3, Policy::StrictMajority)
        .agree(
            &*f,
            BlockChoice::Depth(1),
            Purpose::Plain,
            |p: ReadAt<(u8, u64)>| async move { Ok::<_, ReadError>(words[p.endpoint]) },
        )
        .await;
    assert!(
        matches!(
            r,
            Err(RpcError::EndpointNoMajority {
                n: 3,
                need: 2,
                largest: 1,
                ..
            })
        ),
        "{r:?}"
    );
    let ok = named(3, Policy::StrictMajority)
        .agree(
            &*f,
            BlockChoice::Depth(1),
            Purpose::Plain,
            |p: ReadAt<(u8, u64)>| async move {
                Ok::<_, ReadError>([(1u64, 1u64), (9, 1), (1, 1)][p.endpoint])
            },
        )
        .await
        .unwrap();
    assert_eq!(ok.value, (1, 1), "control: two whole answers equal");
}

#[tokio::test]
async fn four_two_agree_two_fail_is_no_majority() {
    let f = Fake::new(vec![ep(100); 4]);
    let r = agree(
        &named(4, Policy::StrictMajority),
        &f,
        vec![A::V(5), A::V(5), A::Down, A::Down],
    )
    .await;
    assert!(
        matches!(
            r,
            Err(RpcError::EndpointNoMajority {
                n: 4,
                need: 3,
                largest: 2,
                ..
            })
        ),
        "{r:?}"
    );
    // the two fail already when naming their block: they still count in n
    let mut mute = ep(100);
    mute.name = None;
    let f = Fake::new(vec![ep(100), ep(100), mute.clone(), mute]);
    let r = agree(&named(4, Policy::StrictMajority), &f, vec![A::V(5); 4]).await;
    assert!(
        matches!(r, Err(RpcError::EndpointNoMajority { n: 4, need: 3, .. })),
        "{r:?}"
    );
    let f = Fake::new(vec![ep(100); 4]);
    assert!(
        agree(
            &named(4, Policy::StrictMajority),
            &f,
            vec![A::V(5), A::V(5), A::V(5), A::Down]
        )
        .await
        .is_ok(),
        "control: three"
    );
}

#[tokio::test]
async fn need_is_a_strict_majority_of_the_list() {
    let f = Fake::new(vec![ep(100); 2]);
    assert!(
        agree(
            &named(2, Policy::StrictMajority),
            &f,
            vec![A::V(5), A::Down]
        )
        .await
        .is_err(),
        "n = 2 needs both"
    );
    let f = Fake::new(vec![ep(100); 2]);
    assert!(
        agree(
            &named(2, Policy::StrictMajority),
            &f,
            vec![A::V(5), A::V(5)]
        )
        .await
        .is_ok(),
        "control"
    );
    let f = Fake::new(vec![ep(100); 5]);
    assert!(
        agree(
            &named(5, Policy::StrictMajority),
            &f,
            vec![A::V(5), A::V(5), A::V(6), A::Down, A::Down]
        )
        .await
        .is_err(),
        "5 needs 3"
    );
    let f = Fake::new(vec![ep(100); 5]);
    assert!(agree(
        &named(5, Policy::StrictMajority),
        &f,
        vec![A::V(5), A::V(5), A::V(5), A::Down, A::Down]
    )
    .await
    .is_ok());
}

#[tokio::test]
async fn the_block_is_the_need_th_highest_named() {
    // one endpoint names block 1, where the state differs: the read is at the 2nd highest, 100
    let mut old = ep(100);
    old.name = Some(1);
    let f = Fake::new(vec![ep(100), old, ep(100)]);
    let a = named(3, Policy::StrictMajority)
        .agree(
            &*f,
            BlockChoice::Depth(1),
            Purpose::Plain,
            at(&f, vec![A::V(5); 3], true),
        )
        .await
        .unwrap();
    assert_eq!((a.number, a.value), (100, 5_100));
}

#[tokio::test]
async fn a_far_future_liar_at_n_3_agrees_in_the_fallback_round() {
    // F6: honest heads 100 and 99, a liar names 10^9: b = 100, which only one honest endpoint holds; the fallback at 99 agrees
    let mut liar = ep(1_000_000_000);
    liar.fork = 9;
    let f = Fake::new(vec![ep(100), ep(99), liar]);
    let a = named(3, Policy::StrictMajority)
        .agree(
            &*f,
            BlockChoice::Depth(1),
            Purpose::Plain,
            at(&f, vec![A::V(5), A::V(5), A::V(6)], true),
        )
        .await
        .unwrap();
    assert_eq!(
        (a.number, a.members.clone(), a.value, a.highest_named),
        (99, vec![0, 1], 5_099, 1_000_000_000)
    );
}

#[tokio::test]
async fn a_far_future_liar_at_n_5_agrees_in_the_fallback_round() {
    let mut liar = ep(1_000_000_000);
    liar.fork = 9;
    let f = Fake::new(vec![ep(100), ep(100), ep(99), ep(99), liar]);
    let a = named(5, Policy::StrictMajority)
        .agree(
            &*f,
            BlockChoice::Depth(1),
            Purpose::Plain,
            at(&f, vec![A::V(5), A::V(5), A::V(5), A::V(5), A::V(6)], true),
        )
        .await
        .unwrap();
    assert_eq!(a.number, 99);
    assert!(
        a.members.len() >= 3 && !a.members.contains(&4),
        "{:?}",
        a.members
    );
}

#[tokio::test]
async fn two_fast_equal_and_one_hung_decide_before_the_timeout() {
    // F7: endpoint 2 names its block and hangs on the read; the two fast equal answers decide, the hung read is dropped
    let f = Fake::new(vec![ep(100); 3]);
    let p = Pool::new(
        &list_of(&[Class::Named; 3], Policy::StrictMajority, 10_000),
        true,
    );
    let t = Instant::now();
    let a = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        agree(&p, &f, vec![A::V(5), A::V(5), A::Hung]),
    )
    .await
    .expect("decided without the hung endpoint")
    .unwrap();
    assert_eq!(a.members, vec![0, 1]);
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
}

#[tokio::test]
async fn a_slow_endpoint_is_bounded_by_the_read_deadline() {
    // F7: endpoints 0 and 1 disagree; endpoint 2 answers every request after 400 ms (named, header, read, re-check: 1.6 s), equal
    // to endpoint 0; the read's deadline of 1 s ends it
    let mut slow = ep(100);
    slow.delay_ms = 400;
    let f = Fake::new(vec![ep(100), ep(100), slow]);
    let p = Pool::new(
        &list_of(&[Class::Named; 3], Policy::StrictMajority, 1_000),
        true,
    );
    let t = Instant::now();
    let r = agree(&p, &f, vec![A::V(5), A::V(6), A::V(5)]).await;
    assert!(
        matches!(r, Err(RpcError::EndpointNoMajority { .. })),
        "{r:?}"
    );
    assert!(
        t.elapsed() < Duration::from_millis(1_400),
        "within the read's deadline: {:?}",
        t.elapsed()
    );
    let p = Pool::new(
        &list_of(&[Class::Named; 3], Policy::StrictMajority, 5_000),
        true,
    );
    let f = Fake::new(vec![ep(100), ep(100), {
        let mut s = ep(100);
        s.delay_ms = 400;
        s
    }]);
    assert_eq!(
        agree(&p, &f, vec![A::V(5), A::V(6), A::V(5)])
            .await
            .unwrap()
            .members,
        vec![0, 2],
        "control: a longer deadline"
    );
}

#[tokio::test]
async fn an_agreement_below_the_last_agreed_block_is_refused() {
    let p = named(3, Policy::StrictMajority);
    let f = Fake::new(vec![ep(100); 3]);
    assert_eq!(agree(&p, &f, vec![A::V(5); 3]).await.unwrap().number, 100);
    assert_eq!(p.agreed_floor(BlockChoice::Depth(1)), 100);
    let mut lag = ep(100);
    lag.name = Some(90);
    let g = Fake::new(vec![lag.clone(), lag, ep(100)]);
    match agree(&p, &g, vec![A::V(5); 3]).await {
        Err(RpcError::EndpointNoMajority { failures, .. }) => assert!(
            failures.iter().any(|f| f.kind == FailureKind::BehindHead),
            "{failures:?}"
        ),
        r => panic!("{r:?}"),
    }
    assert_eq!(
        g.headers.iter().map(|h| h.load(SeqCst)).sum::<usize>(),
        0,
        "no read at 90"
    );
    assert!(
        agree(&p, &Fake::new(vec![ep(100); 3]), vec![A::V(5); 3])
            .await
            .is_ok(),
        "control: at the floor"
    );
}

#[tokio::test]
async fn strict_majority_without_a_pinned_chain_uid_is_argument() {
    let l = list_of(&[Class::Named; 3], Policy::StrictMajority, 5_000);
    let f = Fake::new(vec![ep(100); 3]);
    let e = agree(&Pool::new(&l, false), &f, vec![A::V(5); 3])
        .await
        .unwrap_err();
    assert_eq!(e.code(), "Argument");
    assert_eq!(f.total(), 0, "before any request");
    assert!(
        agree(&Pool::new(&l, true), &f, vec![A::V(5); 3])
            .await
            .is_ok(),
        "control: pinned"
    );
}

#[tokio::test]
async fn equal_answers_with_an_extra_field_agree() {
    // I1: the read projects an answer to the fields it defines; an honest client's extra `blockTimestamp` is not compared
    let f = Fake::new(vec![ep(100); 3]);
    let raw = [
        serde_json::json!({"data": "0x01", "blockTimestamp": "0x5"}),
        serde_json::json!({"data": "0x01"}),
        serde_json::json!({"data": "0x02"}),
    ];
    let a = named(3, Policy::StrictMajority)
        .agree(
            &*f,
            BlockChoice::Depth(1),
            Purpose::Plain,
            |p: ReadAt<(u8, u64)>| {
                let v = raw[p.endpoint].clone();
                async move { Ok::<_, ReadError>(v["data"].as_str().unwrap().to_string()) }
            },
        )
        .await
        .unwrap();
    assert_eq!((a.value.as_str(), a.members), ("0x01", vec![0, 1]));
}

#[tokio::test]
async fn a_member_whose_block_hash_differs_is_outside_the_group() {
    let mut forked = ep(100);
    forked.fork = 1;
    let f = Fake::new(vec![ep(100), forked, ep(100)]);
    let a = agree(&named(3, Policy::StrictMajority), &f, vec![A::V(5); 3])
        .await
        .unwrap();
    assert_eq!(
        a.members,
        vec![0, 2],
        "the same value at another block hash is another answer"
    );
    // the forked one answers first: the honest two still group by their own hash
    let slow = |d: u64| {
        let mut x = ep(100);
        x.delay_ms = d;
        x
    };
    let mut fast_fork = ep(100);
    fast_fork.fork = 1;
    let f = Fake::new(vec![slow(60), fast_fork, slow(60)]);
    assert_eq!(
        agree(&named(3, Policy::StrictMajority), &f, vec![A::V(5); 3])
            .await
            .unwrap()
            .members,
        vec![0, 2]
    );
    let f = Fake::new(vec![
        ep(100),
        {
            let mut x = ep(100);
            x.fork = 1;
            x
        },
        {
            let mut x = ep(100);
            x.fork = 2;
            x
        },
    ]);
    assert!(
        agree(&named(3, Policy::StrictMajority), &f, vec![A::V(5); 3])
            .await
            .is_err(),
        "three hashes: no majority"
    );
}

#[tokio::test]
async fn a_reorg_during_the_read_is_block_changed() {
    // endpoint 1's header moves after its first read: it leaves at the re-check; 0 and 2 still agree
    let mut reorg = ep(100);
    reorg.reorg_after = Some(1);
    let f = Fake::new(vec![ep(100), reorg.clone(), ep(100)]);
    let a = agree(&named(3, Policy::StrictMajority), &f, vec![A::V(5); 3])
        .await
        .unwrap();
    assert_eq!(a.members, vec![0, 2]);
    // with endpoint 2 lying: no majority (the reorged member does not count)
    let f = Fake::new(vec![ep(100), reorg, ep(100)]);
    match agree(
        &named(3, Policy::StrictMajority),
        &f,
        vec![A::V(5), A::V(5), A::V(6)],
    )
    .await
    {
        Err(RpcError::EndpointNoMajority { failures, .. }) => {
            assert!(failures.iter().any(|f| f.kind == FailureKind::BlockChanged))
        }
        r => panic!("{r:?}"),
    }
}

#[tokio::test]
async fn an_agreed_revert_is_the_revert() {
    let f = Fake::new(vec![ep(100); 3]);
    let e = agree(
        &named(3, Policy::StrictMajority),
        &f,
        vec![A::Rev, A::Rev, A::V(5)],
    )
    .await
    .unwrap_err();
    assert!(
        matches!(e, RpcError::Revert { ref data, .. } if data == &vec![7]),
        "{e:?}"
    );
}

#[tokio::test]
async fn one_endpoint_cannot_agree() {
    let mut l = list_of(&[Class::Named; 2], Policy::StrictMajority, 5_000);
    l = NodeList::new(vec![l.endpoints()[0].clone()], Policy::Failover, 1, 1, 1).unwrap();
    let f = Fake::new(vec![ep(100)]);
    assert_eq!(
        agree(&Pool::new(&l, true), &f, vec![A::V(5)])
            .await
            .unwrap_err()
            .code(),
        "Argument"
    );
}

// ---------------------------------------------------------------- decryption reads

#[tokio::test]
async fn discovered_is_skipped_under_failover() {
    let f = Fake::new(vec![ep(10), ep(10)]);
    let p = Pool::new(
        &list_of(&[Class::Discovered, Class::Named], Policy::Failover, 5_000),
        true,
    );
    let a = p
        .failover(
            &*f,
            Purpose::FeedsDecryption,
            read(&f, vec![A::V(1), A::V(2)]),
        )
        .await
        .unwrap();
    assert_eq!(a.endpoint, 1);
    assert_eq!(
        f.reqs[0].load(SeqCst),
        0,
        "the discovered endpoint is never asked"
    );
    assert_eq!(
        p.failover(&*f, Purpose::Plain, read(&f, vec![A::V(1), A::V(2)]))
            .await
            .unwrap()
            .endpoint,
        0,
        "control: a plain read"
    );
}

#[tokio::test]
async fn only_discovered_is_no_trusted_endpoint() {
    let f = Fake::new(vec![ep(10), ep(10)]);
    let p = Pool::new(
        &list_of(
            &[Class::Discovered, Class::Discovered],
            Policy::Failover,
            5_000,
        ),
        true,
    );
    assert_eq!(
        p.failover(
            &*f,
            Purpose::FeedsDecryption,
            read(&f, vec![A::V(1), A::V(2)])
        )
        .await
        .unwrap_err(),
        RpcError::NoTrustedEndpoint
    );
    assert_eq!(f.total(), 0);
    let q = Pool::new(
        &list_of(
            &[Class::Discovered, Class::Default],
            Policy::Failover,
            5_000,
        ),
        true,
    );
    assert_eq!(
        q.failover(
            &*f,
            Purpose::FeedsDecryption,
            read(&f, vec![A::V(1), A::V(2)])
        )
        .await
        .unwrap()
        .endpoint,
        1,
        "control: default"
    );
}

#[tokio::test]
async fn a_discovered_first_endpoint_moves_the_revert_rule_to_the_first_used() {
    let f = Fake::new(vec![ep(10), ep(10), ep(10)]);
    let p = Pool::new(
        &list_of(
            &[Class::Discovered, Class::Named, Class::Named],
            Policy::Failover,
            5_000,
        ),
        true,
    );
    let e = p
        .failover(
            &*f,
            Purpose::FeedsDecryption,
            read(&f, vec![A::V(1), A::Rev, A::V(3)]),
        )
        .await
        .unwrap_err();
    assert_eq!(
        e,
        RpcError::Revert {
            endpoint: 1,
            data: vec![1],
            reason: "reverted".into()
        },
        "endpoint 1 is the first used"
    );
    let a = p
        .failover(
            &*f,
            Purpose::Plain,
            read(&f, vec![A::Down, A::Rev, A::V(3)]),
        )
        .await
        .unwrap();
    assert_eq!(
        a.endpoint, 2,
        "control: a plain read, endpoint 1 is a later endpoint"
    );
}

#[tokio::test]
async fn discovered_with_n_2_under_agreement_is_refused_before_any_request() {
    let f = Fake::new(vec![ep(100); 2]);
    let p = Pool::new(
        &list_of(
            &[Class::Named, Class::Discovered],
            Policy::StrictMajority,
            5_000,
        ),
        true,
    );
    let r = p
        .agree(
            &*f,
            BlockChoice::Depth(1),
            Purpose::FeedsDecryption,
            at(&f, vec![A::V(5); 2], false),
        )
        .await;
    assert_eq!(r.unwrap_err(), RpcError::AgreementNeedsThree);
    assert_eq!(f.total(), 0);
    assert!(
        p.agree(
            &*f,
            BlockChoice::Depth(1),
            Purpose::Plain,
            at(&f, vec![A::V(5); 2], false)
        )
        .await
        .is_ok(),
        "control: a plain read"
    );
}

#[tokio::test]
async fn discovered_with_n_3_and_a_named_member_agreeing_is_served() {
    let f = Fake::new(vec![ep(100); 3]);
    let p = Pool::new(
        &list_of(
            &[Class::Named, Class::Discovered, Class::Discovered],
            Policy::StrictMajority,
            5_000,
        ),
        true,
    );
    let a = p
        .agree(
            &*f,
            BlockChoice::Depth(1),
            Purpose::FeedsDecryption,
            at(&f, vec![A::V(5), A::V(5), A::V(6)], false),
        )
        .await
        .unwrap();
    assert_eq!(a.members, vec![0, 1]);
}

#[tokio::test]
async fn all_discovered_under_agreement_is_no_trusted_endpoint() {
    let f = Fake::new(vec![ep(100); 3]);
    let p = Pool::new(
        &list_of(&[Class::Discovered; 3], Policy::StrictMajority, 5_000),
        true,
    );
    let r = p
        .agree(
            &*f,
            BlockChoice::Depth(1),
            Purpose::FeedsDecryption,
            at(&f, vec![A::V(5); 3], false),
        )
        .await;
    assert_eq!(r.unwrap_err(), RpcError::NoTrustedEndpoint);
    assert_eq!(f.total(), 0, "before any request");
    assert!(
        p.agree(
            &*f,
            BlockChoice::Depth(1),
            Purpose::Plain,
            at(&f, vec![A::V(5); 3], false)
        )
        .await
        .is_ok(),
        "control: a plain read"
    );
}

#[tokio::test]
async fn a_discovered_majority_against_the_named_member_is_no_majority() {
    let f = Fake::new(vec![ep(100); 3]);
    let p = Pool::new(
        &list_of(
            &[Class::Named, Class::Discovered, Class::Discovered],
            Policy::StrictMajority,
            5_000,
        ),
        true,
    );
    let r = p
        .agree(
            &*f,
            BlockChoice::Depth(1),
            Purpose::FeedsDecryption,
            at(&f, vec![A::V(5), A::V(6), A::V(6)], false),
        )
        .await;
    assert!(
        matches!(r, Err(RpcError::EndpointNoMajority { largest: 2, .. })),
        "{r:?}"
    );
    let a = p
        .agree(
            &*f,
            BlockChoice::Depth(1),
            Purpose::Plain,
            at(&f, vec![A::V(5), A::V(6), A::V(6)], false),
        )
        .await
        .unwrap();
    assert_eq!(
        a.members,
        vec![1, 2],
        "control: a plain read stands on them"
    );
}

#[tokio::test]
async fn discovered_agreeing_first_waits_for_the_named_member() {
    let mut slow = ep(100);
    slow.delay_ms = 150;
    let f = Fake::new(vec![slow, ep(100), ep(100)]);
    let p = Pool::new(
        &list_of(
            &[Class::Named, Class::Discovered, Class::Discovered],
            Policy::StrictMajority,
            5_000,
        ),
        true,
    );
    let t = Instant::now();
    let a = p
        .agree(
            &*f,
            BlockChoice::Depth(1),
            Purpose::FeedsDecryption,
            at(&f, vec![A::V(5); 3], false),
        )
        .await
        .unwrap();
    assert!(
        a.members.contains(&0),
        "decided on the named member's answer: {:?}",
        a.members
    );
    assert!(
        t.elapsed() >= Duration::from_millis(450),
        "after its answer: {:?}",
        t.elapsed()
    );
}

// ---------------------------------------------------------------- plan T13 S1: freshness (max_lag)

/// S1: below `need` honest names one endpoint chose the read block (the need-th highest was the liar's old one). An endpoint
/// counts at `b` only when `b` is within `max_lag` of its own named block: the honest endpoint refuses the liar's old block,
/// so there is no majority instead of an agreed old state. Controls: two honest out of three agree at the head; honest
/// endpoints `max_lag` apart still agree, one block more apart do not.
#[tokio::test]
async fn one_endpoint_cannot_choose_an_old_block() {
    let liar = || {
        let mut l = ep(6);
        l.tip = 100; // it holds every block: an archive node that answers truthfully at the block it chose
        l
    };
    let f = Fake::new(vec![ep(100), liar()]);
    let r = agree(&named(2, Policy::StrictMajority), &f, vec![A::V(5); 2]).await;
    assert!(
        matches!(r, Err(RpcError::EndpointNoMajority { .. })),
        "n = 2: {r:?}"
    );
    let mut down = ep(100);
    down.name = None;
    let f = Fake::new(vec![ep(100), down, liar()]);
    let r = agree(&named(3, Policy::StrictMajority), &f, vec![A::V(5); 3]).await;
    assert!(
        matches!(r, Err(RpcError::EndpointNoMajority { .. })),
        "n = 3, one honest down: {r:?}"
    );
    let f = Fake::new(vec![ep(100), ep(100), liar()]);
    let a = agree(&named(3, Policy::StrictMajority), &f, vec![A::V(5); 3])
        .await
        .unwrap();
    assert_eq!(
        (a.number, a.members),
        (100, vec![0, 1]),
        "control: two honest"
    );
}

#[tokio::test]
async fn honest_endpoints_max_lag_apart_still_agree() {
    let lag = scaas_rpc::endpoint::MAX_LAG;
    let behind = |by: u64| {
        let mut e = ep(100 - by);
        e.tip = 100;
        e
    };
    let f = Fake::new(vec![ep(100), behind(lag)]);
    let a = agree(&named(2, Policy::StrictMajority), &f, vec![A::V(5); 2])
        .await
        .unwrap();
    assert_eq!(
        a.number,
        100 - lag,
        "max_lag apart: the higher one still counts"
    );
    let f = Fake::new(vec![ep(100), behind(lag + 1)]);
    assert!(
        agree(&named(2, Policy::StrictMajority), &f, vec![A::V(5); 2])
            .await
            .is_err(),
        "one block more: it does not"
    );
    let wide = list_of(&[Class::Named; 2], Policy::StrictMajority, 5_000).with_max_lag(lag + 1);
    let f = Fake::new(vec![ep(100), behind(lag + 1)]);
    assert!(
        agree(&Pool::new(&wide, true), &f, vec![A::V(5); 2])
            .await
            .is_ok(),
        "the list's own max_lag"
    );
}

// ---------------------------------------------------------------- plan T13 S2: one floor per BlockChoice

/// A chain whose endpoints are at `latest[i]` (None: down), finalized at `finalized`, holding every block.
struct Chain3 {
    latest: Vec<Option<u64>>,
    finalized: std::sync::Mutex<u64>,
}

impl Probe for Chain3 {
    type Hash = u64;
    async fn same_chain(&self, _: usize, _: Option<Instant>) -> Result<bool, EndpointFailure> {
        Ok(true)
    }
    async fn head(&self, i: usize, _: Option<Instant>) -> Result<u64, EndpointFailure> {
        self.latest[i].ok_or_else(|| fail(i))
    }
    async fn named(
        &self,
        i: usize,
        c: BlockChoice,
        d: Option<Instant>,
    ) -> Result<u64, EndpointFailure> {
        let h = self.head(i, d).await?;
        Ok(match c {
            BlockChoice::Latest => h,
            BlockChoice::Depth(k) => h.saturating_sub(k),
            BlockChoice::Finalized => (*self.finalized.lock().unwrap()).min(h),
            BlockChoice::Number(n) => n,
        })
    }
    async fn header(&self, _: usize, n: u64, _: Option<Instant>) -> Result<u64, EndpointFailure> {
        Ok(n)
    }
}

async fn number_at(p: &Pool, c: &Chain3, choice: BlockChoice) -> Result<u64, RpcError> {
    p.agree(c, choice, Purpose::Plain, |r: ReadAt<u64>| async move {
        Ok::<_, ReadError>(r.number)
    })
    .await
    .map(|a| a.number)
}

/// S2: the agreed-block floor was one number for every choice: after a read at the head every `Finalized` or deeper read (a
/// transaction's state, a relayed operation's) was refused for good. Each choice keeps its own floor now: reads of every choice
/// mix on one pool.
#[tokio::test]
async fn reads_of_every_block_choice_mix_on_one_pool() {
    let c = Chain3 {
        latest: vec![Some(100); 3],
        finalized: std::sync::Mutex::new(60),
    };
    let p = named(3, Policy::StrictMajority);
    assert_eq!(number_at(&p, &c, BlockChoice::Latest).await.unwrap(), 100);
    assert_eq!(
        number_at(&p, &c, BlockChoice::Depth(1)).await.unwrap(),
        99,
        "Depth(1) after Latest"
    );
    assert_eq!(
        number_at(&p, &c, BlockChoice::Finalized).await.unwrap(),
        60,
        "Finalized after both"
    );
    assert_eq!(number_at(&p, &c, BlockChoice::Depth(1)).await.unwrap(), 99);
    assert_eq!(number_at(&p, &c, BlockChoice::Latest).await.unwrap(), 100);
}

/// Each choice's own floor still holds: a `Finalized` read never goes below the finalized block agreed before (control: the
/// head reads are not held back by it).
#[tokio::test]
async fn a_finalized_read_never_goes_below_the_last_agreed_finalized_block() {
    let c = Chain3 {
        latest: vec![Some(100); 3],
        finalized: std::sync::Mutex::new(60),
    };
    let p = named(3, Policy::StrictMajority);
    assert_eq!(number_at(&p, &c, BlockChoice::Finalized).await.unwrap(), 60);
    *c.finalized.lock().unwrap() = 50;
    let r = number_at(&p, &c, BlockChoice::Finalized).await;
    assert!(
        matches!(r, Err(RpcError::EndpointNoMajority { .. })),
        "{r:?}"
    );
    assert_eq!(
        number_at(&p, &c, BlockChoice::Latest).await.unwrap(),
        100,
        "control: Latest"
    );
    assert_eq!(p.agreed_floor(BlockChoice::Finalized), 60);
    assert_eq!(p.agreed_floor(BlockChoice::Latest), 100);
}

/// A read at a named block (a further run of a read longer than one) stands there, far below the head and below what a head or
/// `Finalized` read agreed since, and leaves no floor: a later one may name a lower block still.
#[tokio::test]
async fn a_read_at_a_named_block_stands_there_and_leaves_no_floor() {
    let c = Chain3 {
        latest: vec![Some(1_000); 3],
        finalized: std::sync::Mutex::new(900),
    };
    let p = named(3, Policy::StrictMajority);
    assert_eq!(
        number_at(&p, &c, BlockChoice::Finalized).await.unwrap(),
        900
    );
    assert_eq!(number_at(&p, &c, BlockChoice::Latest).await.unwrap(), 1_000);
    for n in [700, 400] {
        assert_eq!(number_at(&p, &c, BlockChoice::Number(n)).await.unwrap(), n);
        assert_eq!(p.agreed_floor(BlockChoice::Number(n)), 0);
    }
    assert_eq!(p.agreed_floor(BlockChoice::Finalized), 900);
}

/// T13 S17: a revert without data compares by its reason too: two node-side errors without data are no agreed revert. Control:
/// the same reason agrees.
#[tokio::test]
async fn reverts_without_data_compare_by_their_reason() {
    let r = agree(
        &named(3, Policy::StrictMajority),
        &Fake::new(vec![ep(100); 3]),
        vec![
            A::Bare("VM execution error."),
            A::Bare("execution reverted"),
            A::V(5),
        ],
    )
    .await;
    assert!(
        matches!(r, Err(RpcError::EndpointNoMajority { .. })),
        "{r:?}"
    );
    let r = agree(
        &named(3, Policy::StrictMajority),
        &Fake::new(vec![ep(100); 3]),
        vec![
            A::Bare("execution reverted"),
            A::Bare("execution reverted"),
            A::V(5),
        ],
    )
    .await;
    assert!(matches!(r, Err(RpcError::Revert { .. })), "control: {r:?}");
}

/// T13 S15: an endpoint of another chain never counts in an agreement: with it, [5, 5, 6] has one honest 5 and no majority.
/// Control: the same answers from three endpoints of this chain agree on 5.
#[tokio::test]
async fn a_wrong_chain_endpoint_never_counts_in_an_agreement() {
    let mut other = ep(100);
    other.same = Some(false);
    let r = agree(
        &named(3, Policy::StrictMajority),
        &Fake::new(vec![other, ep(100), ep(100)]),
        vec![A::V(5), A::V(5), A::V(6)],
    )
    .await;
    assert!(
        matches!(r, Err(RpcError::EndpointNoMajority { .. })),
        "{r:?}"
    );
    let a = agree(
        &named(3, Policy::StrictMajority),
        &Fake::new(vec![ep(100); 3]),
        vec![A::V(5), A::V(5), A::V(6)],
    )
    .await
    .unwrap();
    assert_eq!((a.value, a.members), (5, vec![0, 1]), "control");
}

/// R13 of the TreeKEM spec (D-4 of its T4-T9 review): the named-only agreement counts the named endpoints only. 3 named and 4
/// discovered: one named liar with the 4 discovered agreeing on its value is refused (need is 2 of the 3 named, and no
/// discovered endpoint is asked); 2 named agreeing is the answer; fewer than 3 named is `AgreementNeedsThree`. The plain
/// agreement over the same list, as the control, takes the liar's group of 5.
#[tokio::test]
async fn the_named_agreement_counts_named_endpoints_only() {
    let mut c = vec![Class::Named; 3];
    c.extend([Class::Discovered; 4]);
    let p = Pool::new(&list_of(&c, Policy::StrictMajority, 5_000), true);
    let f = Fake::new(vec![ep(100); 7]);
    let lie = vec![
        A::V(6),
        A::V(5),
        A::V(7),
        A::V(6),
        A::V(6),
        A::V(6),
        A::V(6),
    ];
    let r = p
        .agree_named(
            &*f,
            BlockChoice::Depth(1),
            Purpose::FeedsDecryption,
            at(&f, lie.clone(), false),
        )
        .await;
    assert!(
        matches!(r, Err(RpcError::EndpointNoMajority { n: 3, need: 2, .. })),
        "{r:?}"
    );
    assert_eq!(
        (3..7).map(|i| f.reqs[i].load(SeqCst)).sum::<usize>(),
        0,
        "no discovered endpoint asked"
    );
    let any = p
        .agree(
            &*f,
            BlockChoice::Depth(1),
            Purpose::FeedsDecryption,
            at(&f, lie, false),
        )
        .await
        .unwrap();
    assert_eq!(
        any.value, 6,
        "control: the plain agreement takes the discovered group"
    );
    let ok = p
        .agree_named(
            &*f,
            BlockChoice::Depth(1),
            Purpose::FeedsDecryption,
            at(
                &f,
                vec![
                    A::V(5),
                    A::V(5),
                    A::V(7),
                    A::V(6),
                    A::V(6),
                    A::V(6),
                    A::V(6),
                ],
                false,
            ),
        )
        .await
        .unwrap();
    assert_eq!((ok.value, ok.members), (5, vec![0, 1]));
    let two = Pool::new(
        &list_of(
            &[
                Class::Named,
                Class::Named,
                Class::Discovered,
                Class::Discovered,
            ],
            Policy::StrictMajority,
            5_000,
        ),
        true,
    );
    let r = two
        .agree_named(
            &*f,
            BlockChoice::Depth(1),
            Purpose::FeedsDecryption,
            at(&f, vec![A::V(5); 4], false),
        )
        .await;
    assert!(matches!(r, Err(RpcError::AgreementNeedsThree)), "{r:?}");
}

// ---------------------------------------------------------------- a read that goes on from an earlier one (ZAP-0056)

async fn agree_from(
    p: &Pool,
    f: &Arc<Fake>,
    source: Source<'_>,
    answers: Vec<A>,
) -> Result<Agreed<u64, (u8, u64)>, RpcError> {
    p.agree_from(
        &**f,
        BlockChoice::Depth(1),
        Purpose::Plain,
        source,
        at(f, answers, false),
    )
    .await
}

/// CLI-RPC-0005 "A caller may name the agreeing group": the named group decides, whoever else agrees and answers first; one
/// of it down and the read is `EndpointNoMajority` though a majority of the list agrees (the control, any group).
#[tokio::test]
async fn a_named_group_alone_decides() {
    let mut eps = vec![ep(100); 5];
    for e in &mut eps[2..] {
        e.delay_ms = 20;
    }
    let f = Fake::new(eps);
    let p = named(5, Policy::StrictMajority);
    let these = Source::These(&[2, 3, 4]);
    let a = agree_from(&p, &f, these, vec![A::V(5); 5]).await.unwrap();
    assert_eq!((a.value, a.members), (5, vec![2, 3, 4]));
    let down = vec![A::V(5), A::V(5), A::V(5), A::V(5), A::Down];
    let e = agree_from(&p, &f, these, down.clone()).await.unwrap_err();
    let RpcError::EndpointNoMajority {
        n, need, largest, ..
    } = e
    else {
        panic!("{e:?}")
    };
    assert_eq!((n, need, largest), (5, 3, 2), "the list's threshold");
    let a = agree_from(&p, &f, Source::Any, down).await.unwrap();
    assert_eq!(a.members.len(), 3);
}

/// The whole procedure stays for a named group: the second round at the next lower number, and the header read again by every
/// member (a member whose block moves under the read is out of it, with no other to take its place).
#[tokio::test]
async fn a_named_group_keeps_both_rounds_and_the_recheck() {
    let p = named(3, Policy::StrictMajority);
    let these = Source::These(&[1, 2]);
    let f = Fake::new(vec![ep(100), ep(100), ep(98)]);
    let a = agree_from(&p, &f, these, vec![A::V(5); 3]).await.unwrap();
    assert_eq!((a.number, a.members), (98, vec![1, 2]));
    let mut moves = ep(100);
    moves.reorg_after = Some(1);
    let f = Fake::new(vec![ep(100), ep(100), moves]);
    let p = named(3, Policy::StrictMajority);
    let e = agree_from(&p, &f, these, vec![A::V(5); 3])
        .await
        .unwrap_err();
    let RpcError::EndpointNoMajority { failures, .. } = &e else {
        panic!("{e:?}")
    };
    assert!(failures
        .iter()
        .any(|x| x.endpoint == 2 && x.kind == FailureKind::BlockChanged));
}

/// Any group but the ones that failed: another one of the same endpoints is taken, and with each of them failed no majority
/// is left.
#[tokio::test]
async fn a_failed_group_never_decides_again() {
    let p = named(3, Policy::StrictMajority);
    let f = Fake::new(vec![ep(100); 3]);
    let mut failed: Vec<Vec<usize>> = vec![];
    for _ in 0..3 {
        let a = agree_from(&p, &f, Source::Not(&failed), vec![A::V(5); 3])
            .await
            .unwrap();
        assert_eq!(a.members.len(), 2);
        assert!(!failed.contains(&a.members), "{:?}", a.members);
        failed.push(a.members);
    }
    let e = agree_from(&p, &f, Source::Not(&failed), vec![A::V(5); 3]).await;
    assert!(
        matches!(e, Err(RpcError::EndpointNoMajority { .. })),
        "{e:?}"
    );
}

/// The groups of one answer in the list's order, each a strict majority of the list with a trusted endpoint in it for a read
/// that feeds a decryption; one endpoint under failover.
#[test]
fn the_groups_of_an_answer_come_in_the_lists_order() {
    use Class::{Discovered, Named};
    let classes = [Discovered, Discovered, Discovered, Named, Named];
    let p = Pool::new(&list_of(&classes, Policy::StrictMajority, 5_000), true);
    let mut failed = vec![];
    while let Some(g) = p.group_of(&[3, 1, 0, 2], &failed, Purpose::FeedsDecryption) {
        failed.push(g);
    }
    assert_eq!(failed, [[0, 1, 3], [0, 2, 3], [1, 2, 3]]);
    assert_eq!(
        p.group_of(&[3, 1, 0, 2], &[], Purpose::Plain),
        Some(vec![0, 1, 2])
    );
    assert_eq!(p.group_of(&[3, 4], &[], Purpose::Plain), None);
    let p = Pool::new(&list_of(&classes, Policy::Failover, 5_000), true);
    assert_eq!(p.group_of(&[3], &[], Purpose::Plain), Some(vec![3]));
    assert_eq!(p.group_of(&[3], &[vec![3]], Purpose::Plain), None);
}

/// Failover from an endpoint: it alone is asked, or every one but those that failed; none left is `EndpointAllFailed`, and a
/// later endpoint stays a later one (its revert no verdict, its head held to the highest seen).
#[tokio::test]
async fn failover_goes_on_from_one_endpoint_or_without_the_failed_ones() {
    let p = named(3, Policy::Failover);
    let f = Fake::new(vec![ep(100), ep(100), ep(90)]);
    let ask = |source: Vec<Vec<usize>>, these: bool, answers: Vec<A>| {
        let (p, f) = (&p, &f);
        async move {
            let s = match these {
                true => Source::These(&source[0]),
                false => Source::Not(&source),
            };
            p.failover_from(&**f, Purpose::Plain, s, read(f, answers))
                .await
        }
    };
    let all = || vec![A::V(1), A::V(2), A::V(3)];
    let a = ask(vec![vec![1]], true, all()).await.unwrap();
    assert_eq!((a.value, a.endpoint), (2, 1));
    assert_eq!(f.reqs[0].load(SeqCst), 0);
    let a = ask(vec![vec![0]], false, all()).await.unwrap();
    assert_eq!((a.value, a.endpoint), (2, 1));
    assert_eq!(f.reqs[0].load(SeqCst), 0);
    let e = ask(vec![vec![0], vec![1], vec![2]], false, all()).await;
    assert!(
        matches!(e, Err(RpcError::EndpointAllFailed { last: None, .. })),
        "{e:?}"
    );
    let e = ask(vec![vec![1]], true, vec![A::V(1), A::Rev, A::V(3)]).await;
    assert!(
        matches!(&e, Err(RpcError::EndpointAllFailed { last: Some(l), .. }) if l.kind == FailureKind::FailoverRevert),
        "{e:?}"
    );
    p.saw_block(100);
    let e = ask(vec![vec![2]], true, all()).await;
    assert!(
        matches!(&e, Err(RpcError::EndpointAllFailed { last: Some(l), .. }) if l.kind == FailureKind::BehindHead),
        "{e:?}"
    );
}

// ---------------------------------------------------------------- PQZ pool L4 Task 7, key-refresh Task 3: who is asked

/// PKR-0005: a failover read starts at the endpoint the caller names and goes on in cyclic order, the ones before the start
/// included; a revert of the start is final, a later one's moves on; a discovered endpoint is not asked for a decryption.
#[tokio::test]
async fn a_failover_read_goes_round_from_the_named_start() {
    use Purpose::Plain;
    let p = named(3, Policy::Failover);
    let run = |fake: Arc<Fake>, start: usize, a: Vec<A>| {
        let p = &p;
        async move {
            p.failover_from(&*fake, Plain, Source::From(start), read(&fake, a))
                .await
        }
    };
    let f = Fake::new(vec![ep(9); 3]);
    let r = run(f.clone(), 1, vec![A::V(0), A::V(1), A::V(2)]).await;
    assert_eq!(r.unwrap().endpoint, 1, "the start answers");
    assert_eq!(f.reqs[0].load(SeqCst), 0, "the list's first is not asked");
    let r = run(f.clone(), 1, vec![A::V(0), A::Down, A::Down]).await;
    assert_eq!(r.unwrap().endpoint, 0, "the ones before the start");
    // the start times out, the second reverts, the third answers
    let r = run(f.clone(), 1, vec![A::V(0), A::Down, A::Rev]).await;
    assert_eq!(r.unwrap().endpoint, 0, "a later revert is no verdict");
    let r = run(f.clone(), 1, vec![A::V(0), A::Rev, A::V(2)]).await;
    assert_eq!(r.unwrap_err().code(), "Revert", "the start's revert is");

    let l = list_of(
        &[Class::Discovered, Class::Named, Class::Named],
        Policy::Failover,
        5_000,
    );
    let p = Pool::new(&l, true);
    let f = Fake::new(vec![ep(9); 3]);
    let r = p
        .failover_from(
            &*f,
            Purpose::FeedsDecryption,
            Source::From(2),
            read(&f, vec![A::V(0), A::Down, A::Down]),
        )
        .await;
    assert!(
        r.is_err() && f.reqs[0].load(SeqCst) == 0,
        "no discovered one"
    );
}

/// The round's sources from nothing asked, `silent` the endpoint that did not answer each time.
fn round(
    p: &Pool,
    purpose: Purpose,
    silent: impl Fn(&[usize]) -> Option<usize>,
) -> Vec<Vec<usize>> {
    let mut asked: Vec<Vec<usize>> = vec![];
    while let Some(g) = p
        .next_source(&asked, asked.last().and_then(|g| silent(g)), purpose)
        .unwrap()
    {
        assert!(!asked.contains(&g), "{g:?} asked twice in {asked:?}");
        asked.push(g);
    }
    asked
}

#[test]
fn a_round_asks_every_source_once_in_one_order() {
    use Purpose::{FeedsDecryption, Plain};
    let none = |_: &[usize]| None;
    let f = named(3, Policy::Failover);
    assert_eq!(round(&f, Plain, none), [[0], [1], [2]]);
    // a read that went on from the second to the third asked both: the first is left
    assert_eq!(
        f.next_source(&[vec![1], vec![2]], None, Plain).unwrap(),
        Some(vec![0])
    );
    let m = named(3, Policy::StrictMajority);
    assert_eq!(round(&m, Plain, none), [[0, 1], [1, 2], [0, 2]]);
    // A did not answer: BC, whatever was asked last
    assert_eq!(
        m.next_source(&[vec![0, 2]], Some(0), Plain).unwrap(),
        Some(vec![1, 2])
    );
    // no source without it is left: one with it
    assert_eq!(
        m.next_source(&[vec![0, 1], vec![1, 2]], Some(2), Plain)
            .unwrap(),
        Some(vec![0, 2])
    );
    assert_eq!(
        round(&named(2, Policy::StrictMajority), Plain, none),
        [[0, 1]]
    );
    // all ten of five, not the five rotations alone, and A, B, D among them while C and E never answer
    let five = named(5, Policy::StrictMajority);
    assert_eq!(round(&five, Plain, none).len(), 10);
    let bad = |g: &[usize]| g.iter().copied().find(|i| [2, 4].contains(i));
    let r = round(&five, Plain, bad);
    let abd = r.iter().position(|g| *g == [0, 1, 3]);
    assert!(r.len() == 10 && abd.is_some(), "{r:?}");
    // A named, B and C discovered: never BC for a read that feeds a decryption
    let d = [Class::Named, Class::Discovered, Class::Discovered];
    let mixed = |policy| Pool::new(&list_of(&d, policy, 5_000), true);
    let sm = mixed(Policy::StrictMajority);
    assert_eq!(round(&sm, FeedsDecryption, none), [[0, 1], [0, 2]]);
    assert_eq!(round(&sm, Plain, none).len(), 3, "the control");
    assert_eq!(
        round(&mixed(Policy::Failover), FeedsDecryption, none),
        [[0]]
    );
}
