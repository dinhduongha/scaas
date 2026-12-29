// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 7: a node that fails after the request was admitted (VS-0018's end, ARCH-POS-0015). The creator finishes its own record on
//! the next node, the quota asked once.
#![recursion_limit = "256"]

mod common;
#[path = "common/lean.rs"]
mod lean;
#[path = "common/world.rs"]
mod world;

use lean::*;
use scaas_pqz_verifier::Quota;
use serde_json::Value;
use world::*;

struct Once(Arc<AtomicUsize>);

#[async_trait]
impl Quota for Once {
    async fn quota(
        &self,
        _: &B256,
        _: &scaas_pqz_verifier::lean::Request,
        _: &B256,
    ) -> Result<(), String> {
        self.0.fetch_add(1, SeqCst);
        Ok(())
    }
}

struct Run {
    l: Lean,
    q: Value,
    hooks: Arc<AtomicUsize>,
    signed: Arc<AtomicUsize>,
}

impl Run {
    fn new(set: impl FnOnce(&mut World), config: &str) -> Self {
        let (st, proof) = vector("TRANSFER", None);
        let q = asking_op(&single(A, 0, B), &st, &proof);
        let mut w = world(&st, &[A, B, AUD]);
        set(&mut w);
        let (hooks, signed) = (Arc::<AtomicUsize>::default(), Arc::<AtomicUsize>::default());
        let quota = Arc::new(Once(hooks.clone()));
        let key = Signing {
            count: signed.clone(),
            len: 0,
        };
        let dir = Arc::new(Dir::new());
        let l = Lean::at(&dir, w, all_valid(), config, key, |s| s.with_quota(quota));
        Self {
            l,
            q,
            hooks,
            signed,
        }
    }
    /// The answer, then the hook's calls and the signatures.
    async fn ends(&self) -> (Result<(), String>, [usize; 2]) {
        let r = self.l.answer(&self.q).await.map(|_| ());
        (r, [&self.hooks, &self.signed].map(|c| c.load(SeqCst)))
    }
}

/// R28-5.
#[tokio::test]
async fn undecodable_view_return_then_a_valid_node_one_verdict_one_hook_call() {
    let r = Run::new(
        |w| {
            w.nodes = 2;
            let view = T::transferSingleStatementCall::SELECTOR;
            w.garbles.insert(view, vec![0]);
        },
        &CONFIG,
    );
    assert_eq!(r.ends().await, (Ok(()), [1, 1]));
    // the second node was asked everything again, at its own block
    let seen = r.l.world().seen.clone();
    let from = seen.iter().position(|s| s.0 == 1).unwrap();
    assert!(from == 5 && seen[from..].iter().all(|&s| s == (1, 101)));
    let head = &seen[from..];
    assert!(head.len() > 5, "the subject's reads too: {head:?}");
}

/// R27-5, at each read after the admission's four.
#[tokio::test]
async fn transport_failure_after_admission_finished_on_the_second_node() {
    let whole = Run::new(|_| {}, &CONFIG);
    assert_eq!(whole.ends().await, (Ok(()), [1, 1]));
    let reads = whole.l.world().seen.len();
    assert!(reads > 10);
    for answered in 4..reads {
        let r = Run::new(
            |w| {
                w.nodes = 2;
                w.down.insert(0, answered);
            },
            &CONFIG,
        );
        assert_eq!(r.ends().await, (Ok(()), [1, 1]), "after {answered}");
    }
}

/// With no node left the record is final by the service's own failure, and a repeat is told the same.
#[tokio::test]
async fn no_node_left_after_admission_finalises_rpc_unavailable() {
    let down = Err("RPC_UNAVAILABLE".to_string());
    let after = |answered: usize| {
        Run::new(
            |w| {
                w.nodes = 2;
                w.down.extend([(0, answered), (1, answered)]);
            },
            &CONFIG,
        )
    };
    let r = after(6);
    assert_eq!(r.ends().await, (down.clone(), [1, 0]));
    assert!(r.l.left(&r.q).await.unwrap().result.is_some());
    r.l.world().down.clear();
    assert_eq!(r.ends().await, (down.clone(), [1, 0]));
    // before the admission nothing is kept, and the same request is served later
    let r = after(3);
    assert_eq!(r.ends().await, (down, [0, 0]));
    assert_eq!(r.l.left(&r.q).await, None);
    r.l.world().down.clear();
    assert_eq!(r.ends().await, (Ok(()), [1, 1]));
}

/// R29-6: nodes 0 and 1 take the subject's signature, nodes 1 and 2 agree on the keys' owners.
#[tokio::test]
async fn majority_split_between_admission_and_later_reads_is_rpc_no_majority() {
    let split = Run::new(
        |w| {
            w.nodes = 3;
            w.rejects.insert(2);
            w.lie.insert(0, D);
        },
        &strict_config(),
    );
    let none = Err("RPC_NO_MAJORITY".to_string());
    assert_eq!(split.ends().await, (none, [0, 0]));
    assert_eq!(split.l.left(&split.q).await, None);
    // nodes 0 and 1 agree across both
    let agreed = Run::new(
        |w| {
            w.nodes = 3;
            w.rejects.insert(2);
            w.lie.insert(2, D);
        },
        &strict_config(),
    );
    assert_eq!(agreed.ends().await, (Ok(()), [1, 1]));
}
