// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 34 over the scripted pool: what a node is asked for by a prepare that proves is what it is asked for by one
//! the wallet's own secrets refuse (CLI-SDK-0010, ARCH-POS-0013), and the review's quote asks nothing. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::owed::{PqzAnonOwed, PqzAnonOwedBy};
use super::ragequit::{PqzAnonRagequit, PqzAnonRagequitProve, PqzAnonRagequitTerms};
use super::scan::PqzAnonNoteId;
use super::spend::{PqzAnonCarrier, PqzAnonPayout, PqzAnonWithdraw};
use super::world::*;
use crate::confidential::PqzAnonStepTwo;
use crate::op::{Prepared, SubmitPath};
use crate::SdkError;
use std::future::Future;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::Arc;

const LANE: [u8; 20] = [0xaa; 20];
const NONE: PqzAnonNoteId = PqzAnonNoteId::Deposit { deposit_no: 77 };

fn hex(b: &[u8]) -> String {
    crate::text::hex(b)
}

/// `refused` and `proved` ask the same: the first refused as `Argument` with no proof, the second one proof. The refused one runs once
/// before, for what a process reads once.
async fn alike<T, A, B>(w: &World, refused: impl Fn() -> A, proved: B) -> T
where
    A: Future<Output = Result<T, SdkError>>,
    B: Future<Output = Result<T, SdkError>>,
{
    let proofs = || w.sdk.proofs.load(SeqCst);
    let was = proofs();
    let mut asked = vec![];
    for _ in 0..2 {
        traced(&w.node);
        assert_eq!(refused().await.err().unwrap().code(), "Argument");
        asked = traced(&w.node);
    }
    assert_eq!(proofs(), was, "refused before its proof");
    let out = proved.await.unwrap();
    assert_eq!(proofs(), was + 1);
    assert!(!asked.is_empty());
    assert_eq!(asked, traced(&w.node));
    out
}

/// The review's quote of `p` asks the node nothing.
async fn quoted(w: &World, p: &Arc<Prepared>, path: SubmitPath) {
    traced(&w.node);
    let q = w.sdk.op().quote(p.clone(), path).await;
    assert!(traced(&w.node).is_empty(), "{:?}", q.map(|_| ()));
}

fn withdraw(w: &World, (note, position): (PqzAnonNoteId, u32), amount: u64) -> PqzAnonWithdraw {
    PqzAnonWithdraw {
        scan: w.r.clone(),
        note,
        position,
        payout: PqzAnonPayout::Public {
            recipient: hex(&OTHER),
        },
        amount: amount.to_string(),
        by: PqzAnonCarrier::Own {
            account: hex(&LANE),
            linked: true,
            fee_b: None,
            fee_l: None,
        },
        payee: None,
        confirmed: None,
        change: None,
        valid_blocks: 100,
        second_auditor: None,
    }
}

/// A withdraw above its note, and one of a note this wallet has not.
#[tokio::test(flavor = "multi_thread")]
async fn pool_withdraw_prepare_requests_equal_for_every_outcome() {
    let mut w = World::payee(false).await;
    w.sim.paid(400, false, (1, 5));
    w.land();
    let id = named(one(&w.scan().await));
    let c = w.sdk.confidential();
    let above = || c.pqz_anon_withdraw(withdraw(&w, id, 401));
    let p = alike(&w, above, c.pqz_anon_withdraw(withdraw(&w, id, 300))).await;
    quoted(&w, &p, SubmitPath::Gateway).await;
    let none = || c.pqz_anon_withdraw(withdraw(&w, (NONE, 0), 300));
    alike(&w, none, c.pqz_anon_withdraw(withdraw(&w, id, 300))).await;
}

/// A step B of a spend that is not this wallet's.
#[tokio::test(flavor = "multi_thread")]
async fn pool_step_b_prepare_requests_equal_for_every_outcome() {
    let mut w = World::payee(false).await;
    w.keyed(1);
    let a = w.sim.paid(1_000, false, (1, 5));
    w.land();
    w.scan().await;
    w.sim.theirs(&a, 300);
    w.land();
    let nf = one(&w.scan().await).spends[0].nullifier.clone();
    let c = w.sdk.confidential();
    let of = |nf: String| {
        let by = PqzAnonOwedBy::Own {
            account: hex(&LANE),
            linked: true,
            fee_recipient: Some(hex(&OTHER)),
        };
        c.pqz_anon_withdraw_owed(w.r.clone(), nf, by, 100)
    };
    let o = alike(&w, || of(hex(&[1; 64])), of(nf.clone())).await;
    let PqzAnonOwed::Ready { prepared } = o else {
        panic!("{o:?}")
    };
    quoted(&w, &prepared, SubmitPath::Gateway).await;
}

/// A wallet whose step A owes its link and its step B, in the last scan; the spend's nullifier.
pub(super) async fn owing_a_link() -> (World, String) {
    owing_a_link_to(false).await
}

/// [`owing_a_link`], the spend's payout paid, `own`, to this wallet's own account.
pub(super) async fn owing_a_link_to(own: bool) -> (World, String) {
    use super::pages::abi::PqzPoolLinkRecord;
    use scaas_ua::facade::pqz_pool::{Line, Spent};
    let (mut w, _) = World::signing(false, 0x0131).await;
    if own {
        let payer = own_account(&w.sdk, &w.r.seed).0.unwrap();
        w.to = crate::confidential::words::pad(
            &crate::op::addr20(&payer.to_ascii_lowercase()).unwrap(),
        );
    }
    let (ua, t) = (w.depositors.0, token());
    let of = wallet(OWNER);
    let me = of.pqz_pool_spend(ua).unwrap();
    let (n, salt) = (w.sim.public(1_000), [0x5a; 16]);
    let nf = w.sim.nf(&me, &n);
    w.sim
        .spend_with(&me, &n, 400, How::StepA, Change::Kept, salt, None);
    let spent = Spent {
        chain_uid: t.chain_uid,
        token: t.token,
        nf,
        salt,
    };
    let rho = derived(&me, &t, Line::RhoL(spent));
    let no = [n.no.into(), 0, 0, 0, 0, 0, 0, 0];
    let owes = PqzPoolLinkRecord {
        linkCommit: digest(&w.sim.hist.hash().two(12, &[], &rho, &no)),
        ..Default::default()
    };
    w.keyed(1);
    w.audited(ua, None);
    let of = w.sim.spends.last().unwrap().key;
    w.node.s.lock().unwrap().links.insert(of, owes);
    w.land();
    let nf = one(&w.scan().await).spends[0].nullifier.clone();
    (w, nf)
}

/// The link of a spend that is not this wallet's; of a step A that owes both, the link is the first.
#[tokio::test(flavor = "multi_thread")]
async fn pool_link_prepare_requests_equal_for_every_outcome() {
    let (w, nf) = owing_a_link().await;
    let c = w.sdk.confidential();
    let link = |nf: String| {
        let by = PqzAnonOwedBy::Own {
            account: hex(&LANE),
            linked: true,
            fee_recipient: Some(hex(&OTHER)),
        };
        c.pqz_anon_withdraw_owed(w.r.clone(), nf, by, 100)
    };
    let o = alike(&w, || link(hex(&[1; 64])), link(nf.clone())).await;
    let PqzAnonOwed::Ready { prepared } = o else {
        panic!("{o:?}")
    };
    assert_eq!(prepared.entry(), "mtxPoolLink");
    quoted(&w, &prepared, SubmitPath::Gateway).await;
}

/// A ragequit, and the owner's half of a cooperative one, of a note this wallet has not.
#[tokio::test(flavor = "multi_thread")]
async fn pool_ragequit_prepare_requests_equal_for_every_outcome() {
    let (mut w, key) = World::signing(false, 0x0131).await;
    w.sim.public(400);
    w.land();
    let id = one(&w.scan().await).id;
    let own = own_account(&w.sdk, &w.r.seed);
    let c = w.sdk.confidential();
    let of = |note| {
        c.pqz_anon_ragequit(PqzAnonRagequit {
            scan: w.r.clone(),
            key: key.clone(),
            note,
            value: "400".into(),
            hidden: false,
            valid_blocks: 100,
            own_account: own.0.clone(),
            own_link: own.1.clone(),
        })
    };
    let p = alike(&w, || of(NONE), of(id)).await;
    let payer = native(&w.r.seed, 0);
    quoted(&w, &p, SubmitPath::SelfRelay { payer }).await;

    let mut w = World::payee(false).await;
    w.sim.paid(400, false, (1, 5));
    w.land();
    let id = one(&w.scan().await).id;
    let c = w.sdk.confidential();
    let of = |value: &str| {
        c.pqz_anon_ragequit_prove(PqzAnonRagequitProve {
            scan: w.r.clone(),
            note: id,
            confirmed: PqzAnonRagequitTerms {
                depositor: hex(&w.depositors.0),
                value: value.into(),
            },
            valid_blocks: 100,
        })
    };
    alike(&w, || of("399"), of("400")).await;
}

/// ARCH-POS-0013: a step 2 whose credit does not open asks for what one that opens does: a node that feeds another credit learns nothing
/// from the next request.
#[tokio::test(flavor = "multi_thread")]
async fn pool_step_two_prepare_requests_equal_for_every_outcome() {
    use super::handoff::tests::{world, UNTIL};
    let mut asked = vec![];
    for lying in [false, true] {
        let w = world().await;
        if lying {
            let blob = low(blob_ptr(0));
            let mut c = w.node.c.lock().unwrap();
            let mut b = crate::text::unhex(&c.code[&blob]).unwrap();
            // inside `u`, behind the leading zero byte and the salt
            b[40] ^= 1;
            c.code.insert(blob, hex(&b));
        }
        w.scan().await;
        traced(&w.node);
        let c = w.sdk.confidential();
        let own = own_account(&w.sdk, &w.r.seed);
        let r = c
            .pqz_anon_deposit_complete(w.r.clone(), 0, UNTIL, own.0, own.1)
            .await;
        asked.push(traced(&w.node));
        match r {
            Ok(PqzAnonStepTwo::Ready { prepared }) if !lying => {
                let payer = native(&w.r.seed, 0);
                quoted(&w, &prepared, SubmitPath::SelfRelay { payer }).await;
            }
            Err(e) if lying => assert_eq!(e.code(), "Argument"),
            r => panic!("{r:?}"),
        }
    }
    assert!(!asked[0].is_empty());
    assert_eq!(asked[0], asked[1]);
}
