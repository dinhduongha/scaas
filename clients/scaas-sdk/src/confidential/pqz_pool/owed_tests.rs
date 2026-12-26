// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Tasks 30 and 31, the continuations, over the scripted pool of the scan's tests: a step B proved from a committed
//! scan alone, again after its recipient rotated, and every answer before a proof. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::world::*;
use super::*;
use alloy::primitives::U256;
use std::sync::atomic::Ordering::SeqCst;

const LANE: [u8; 20] = [0xaa; 20];

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}

fn own(linked: bool) -> PqzAnonOwedBy {
    PqzAnonOwedBy::Own {
        account: hex(&LANE),
        linked,
    }
}

/// A received note of 1,000 with a step A of 300 landed, its obligation in the last scan; the spend's nullifier.
async fn stepped(keyed: Option<u64>) -> (World, String) {
    let mut w = World::payee(false).await;
    if let Some(v) = keyed {
        w.keyed(v);
    }
    let a = w.sim.paid(1_000, false, (1, 5));
    w.land();
    w.scan().await;
    w.sim.theirs(&a, 300);
    w.land();
    let nf = one(&w.scan().await).spends[0].nullifier.clone();
    (w, nf)
}

impl World {
    async fn owed(&self, nf: &str, by: PqzAnonOwedBy) -> Result<PqzAnonOwed, SdkError> {
        let c = self.sdk.confidential();
        c.pqz_anon_withdraw_owed(self.r.clone(), nf.into(), by, 100)
            .await
    }
    fn owed_proofs(&self) -> u32 {
        self.sdk.proofs.load(SeqCst)
    }
}

fn ready(o: PqzAnonOwed) -> Arc<Prepared> {
    match o {
        PqzAnonOwed::Ready { prepared } => prepared,
        o => panic!("{o:?}"),
    }
}

/// PKR-0004: a wallet with nothing but its scan proves the step B, to the key the scan holds, and to the new one after a rotation.
#[tokio::test(flavor = "multi_thread")]
async fn a_step_b_is_proved_from_the_scan_and_again_after_a_rotation() {
    let (w, nf) = stepped(Some(1)).await;
    let text = |v: &Value| v.as_str().map_or_else(|| v.to_string(), str::to_owned);
    for (version, proofs) in [(1, 1), (2, 2)] {
        if version == 2 {
            w.keyed(2);
            w.later();
            w.scan().await;
        }
        let p = ready(w.owed(&nf, own(true)).await.unwrap());
        assert_eq!(
            (p.entry(), w.owed_proofs()),
            ("mtxPoolWithdrawStepB".into(), proofs)
        );
        let m = &p.t.message;
        assert_eq!(text(&m["recipientKeyVersion"]), version.to_string());
        assert_eq!(text(&m["relayer"]), hex(&LANE));
        let row = p.t.pqz_pool.get().unwrap();
        let key = nullifier_key(&unhex(&nf).unwrap());
        assert_eq!(row.ends, Ends::Continuation { key, event: 5 });
        assert_eq!((row.class, row.relayer), (Class::Continuation, Some(LANE)));
        assert_eq!(row.door, None);
    }
}

/// PQP-0092, PQP-0093, PKR-0003: each answered before any proof; none asks a node for more than another does.
#[tokio::test(flavor = "multi_thread")]
async fn what_is_owed_is_told_before_a_proof() {
    let (mut w, nf) = stepped(None).await;
    // the recipient's word states no key: it waits for the next scan, never for a read of its own
    w.asked();
    let waits = w.owed(&nf, own(true)).await.unwrap();
    assert!(matches!(waits, PqzAnonOwed::Waits), "{waits:?}");
    let of_mine = w.asked();
    let other = format!(
        "{}{}",
        &nf[..nf.len() - 1],
        if nf.ends_with('0') { 1 } else { 0 }
    );
    assert_eq!(code(w.owed(&other, own(true)).await), "Argument");
    assert_eq!(of_mine, w.asked(), "the same requests whose spend it is");
    assert_eq!(code(w.owed(&nf, own(false)).await), "ConfirmationMissing");
    let anyone = PqzAnonOwedBy::Anyone { linked: false };
    assert_eq!(code(w.owed(&nf, anyone).await), "ConfirmationMissing");
    assert_eq!(
        code(w.owed(&nf, PqzAnonOwedBy::Relayer).await),
        "SubmitPathNone"
    );
    w.step_b();
    w.land();
    w.scan().await;
    let landed = w.owed(&nf, own(true)).await.unwrap();
    assert!(matches!(landed, PqzAnonOwed::Landed), "{landed:?}");
    assert_eq!(w.owed_proofs(), 0);
}

/// A pool that was never scanned here gives nothing to build from.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_built_before_a_scan() {
    let w = World::payee(false).await;
    let nf = hex(&[1; 64]);
    let o = w.owed(&nf, own(true)).await.unwrap();
    assert!(matches!(o, PqzAnonOwed::Waits), "{o:?}");
}

/// The record's own values, and what is owed first: the link, then the step B; a landed one owes nothing.
#[test]
fn a_record_says_what_it_owes() {
    let d = |n: u64| super::super::pages::Digest {
        w0: U256::from(n),
        w1: U256::from(n + 1),
    };
    let mut s = Spend::default();
    s.nullifier.kind = 3;
    s.nullifier.auditorEpoch = 1;
    s.stepA.cw = d(7);
    s.stepA.recipient = [3; 32].into();
    s.stepA.feeB = 9;
    s.link.linkCommit = d(20);
    s.link.feeL = 4;
    let of = |s: &Spend| Parent::of(s, "0x", 5, &[[1; 32], [2; 32]]);
    let p = of(&s);
    let (cw, _, to, fee) = p.pays.unwrap();
    assert_eq!((cw, to, fee), (super::digest(el(&d(7))), [3; 32], 9));
    assert_eq!(p.link, Some((super::digest(el(&d(20))), 4)));
    assert_eq!((p.auditor, p.until, p.deposit_no), (Some([2; 32]), None, 5));
    s.link.linked = true;
    assert!(of(&s).link.is_none() && of(&s).pays.is_some());
    s.stepA.consumed = true;
    assert!(of(&s).link.is_none() && of(&s).pays.is_none());
    // a public withdraw's record: the link alone
    s.nullifier.kind = 1;
    (s.link.linked, s.stepA.consumed) = (false, false);
    assert!(of(&s).link.is_some() && of(&s).pays.is_none());
}
