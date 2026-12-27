// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! BCF-0006 on the scheduling path of wasm32 (Zether anonymity L4 Task 30): the watch loop over the fake chain, a read due
//! every 20 ms, while a ragequit's `prepare` proves or is refused. A listed plain token's reads are the watch's alone.
//! UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::expect_used)]
use super::*;
use crate::account::AddWatch;
use crate::confidential::pool_deposit::tests::D;
use crate::confidential::pool_notes::{ZetherAnonNoteRef, ZetherAnonScanRequest};
use crate::confidential::pool_ragequit::ZetherAnonRagequit;
use crate::confidential::pool_read::tests::{forget, log};
use crate::confidential::pool_srs::load_for_tests;
use crate::op::{KeyRef, Prepared, SubmitPath};
use std::time::Duration;

const ACC: &str = "0x00000000000000000000000000000000000000000000000000000000000acc01";
const PLAIN: &str = "0x7070707070707070707070707070707070707070";

struct Watched {
    d: D,
    s: Arc<Sdk>,
    scan: ZetherAnonScanRequest,
}

impl Watched {
    /// A wallet of the pool that watches an account on a chain profile with one more token, reads flowing.
    async fn new(pauses: bool) -> Watched {
        load_for_tests();
        let d = D::new("lineage_bundle", "final").await;
        {
            let mut c = d.r.c.lock().unwrap();
            let t = ("P".into(), "P".into(), 0, d.r.uid.clone());
            c.tokens.insert(PLAIN.into(), t);
            c.balances.insert(PLAIN.into(), 1);
        }
        let listed = crate::ListedToken {
            address: PLAIN.into(),
            symbol: "P".into(),
            decimals: 0,
        };
        let (s, seed) = d.r.peer(|p| p.tokens.push(listed)).await;
        s.preview.pauses.store(pauses, SeqCst);
        let row = AddWatch {
            seed: seed.clone(),
            watch: ACC.into(),
            name: "acc".into(),
        };
        s.account().add_watch(row).await.unwrap();
        s.watch(ACC.into(), vec!["local".into()]).await.unwrap();
        let scan = ZetherAnonScanRequest {
            seed,
            ..d.zether_scan()
        };
        let w = Watched { d, s, scan };
        w.flows(3, "control: the watch reads").await;
        w
    }

    /// The watch's reads in the next 400 ms.
    async fn reads(&self) -> usize {
        forget(&self.d.r.c);
        tokio::time::sleep(Duration::from_millis(400)).await;
        self.count()
    }

    /// Waits until the watch has read `n` times more: they are due every 20 ms, but a loaded machine makes them late.
    async fn flows(&self, n: usize, what: &str) {
        forget(&self.d.r.c);
        for _ in 0..600 {
            if self.count() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let made = self.count();
        assert!(made >= n, "{what}: {made} reads in a minute");
    }

    fn count(&self) -> usize {
        let all = log(&self.d.r.c);
        let of = all.iter().filter(|r| r.to_string().contains(&PLAIN[2..]));
        of.count()
    }

    /// The exit of the note at `root` (77: none is there, refused), its bound `until`, and the watch's reads while it ran.
    async fn prepare(&self, root: u64, until: u64) -> (Option<Arc<Prepared>>, usize) {
        forget(&self.d.r.c);
        let q = ZetherAnonRagequit {
            own_account: None,
            key: KeyRef::Ua {
                seed: self.scan.seed.clone(),
                kind: crate::confidential::ZETHER_KIND,
                account: 0,
                index: 0,
            },
            scan: self.scan.clone(),
            note: ZetherAnonNoteRef::Root { root },
            value: "500".into(),
            valid_until_block: until,
        };
        let r = self.s.confidential().zether_anon_ragequit(q).await;
        (r.ok(), self.count())
    }
}

/// A refused preview: no read is issued from its start until the application acknowledges it; `end_preview` with none open
/// does nothing.
#[tokio::test(flavor = "multi_thread")]
async fn no_watch_read_during_a_refused_preview_until_acknowledged() {
    let w = Watched::new(true).await;
    w.s.op().end_preview();
    w.flows(1, "no preview was open").await;
    let (p, during) = w.prepare(77, 1 << 40).await;
    assert!(p.is_none());
    // one already on its way when the preview started
    assert!(during <= 1, "{during} reads during the preview");
    assert_eq!(w.reads().await, 0, "its return ended the pause");
    assert_eq!(w.reads().await, 0, "a timer ended the pause");
    w.s.op().end_preview();
    w.flows(1, "reads resume").await;
}

/// A successful preview left unanswered: no read through and past its bound; a cancel, then a `submit`, resumes them.
#[tokio::test(flavor = "multi_thread")]
async fn no_watch_read_during_an_unanswered_preview_past_expiry() {
    let w = Watched::new(true).await;
    let fin = w.d.r.c.lock().unwrap().finalized;
    let (p, during) = w.prepare(0, fin + 20).await;
    assert!(p.is_some() && during <= 1, "{during}");
    assert_eq!(w.reads().await, 0);
    {
        let mut c = w.d.r.c.lock().unwrap();
        c.head += 100;
        c.finalized += 100;
    }
    assert_eq!(w.reads().await, 0, "the bound's passing ended the pause");
    w.s.op().end_preview();
    w.flows(1, "cancelled").await;

    let (p, _) = w.prepare(0, 1 << 40).await;
    let p = p.unwrap();
    assert_eq!(w.reads().await, 0);
    let op = w.s.op();
    let q = op.quote(p.clone(), SubmitPath::Gateway).await.unwrap();
    assert_eq!(w.reads().await, 0, "the review's quote is no answer");
    op.submit(p, q).await.unwrap();
    w.flows(1, "submitted").await;
}

/// Natively the proof runs off the executor: reads fall due and are made during a preview of either outcome.
#[tokio::test(flavor = "multi_thread")]
async fn native_watch_reads_on_time_during_a_preview() {
    let w = Watched::new(cfg!(target_arch = "wasm32")).await;
    for root in [77, 0] {
        let (p, during) = w.prepare(root, 1 << 40).await;
        assert_eq!(p.is_some(), root == 0);
        // a refusal proves nothing and may be over before a second read falls due
        assert!(during > 1 || root == 77, "{root}: {during} reads");
        w.flows(3, "reads after a preview").await;
    }
}
