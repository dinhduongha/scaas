// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 30 over the scripted pool of the scan's tests: one real proof of a public payout, and every refusal before
//! any. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::ops::Ends;
use super::super::relay::Priced;
use super::super::scan::PqzAnonAspLists;
use super::super::world::*;
use super::*;
use scaas_rpc::node::{PqzPoolFeeMin, PqzPoolToken};
use std::sync::atomic::Ordering::SeqCst;

const LANE: [u8; 20] = [0xaa; 20];

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}

fn own(linked: bool) -> PqzAnonCarrier {
    PqzAnonCarrier::Own {
        account: hex(&LANE),
        linked,
        fee_b: None,
        fee_l: None,
    }
}

impl World {
    fn withdraw(&self, note: &PqzAnonNoteId, amount: u64) -> PqzAnonWithdraw {
        PqzAnonWithdraw {
            scan: self.r.clone(),
            note: note.clone(),
            payout: PqzAnonPayout::Public {
                recipient: hex(&OTHER),
            },
            amount: amount.to_string(),
            by: own(true),
            payee: None,
            confirmed: None,
            change: None,
            valid_blocks: 100,
        }
    }
    async fn spends(&self, r: PqzAnonWithdraw) -> Result<Arc<Prepared>, SdkError> {
        self.sdk.confidential().pqz_anon_withdraw(r).await
    }
    fn proofs(&self) -> u32 {
        self.sdk.proofs.load(SeqCst)
    }
}

/// PQP-0116: a public payout proved at the head's newest root for the one relayer named, the rest its change; ended by the record's
/// own values.
#[tokio::test(flavor = "multi_thread")]
async fn a_public_payout_is_proved_for_the_carrier_named() {
    let mut w = World::payee(false).await;
    w.sim.paid(400, false, (1, 5));
    w.land();
    let id = one(&w.scan().await).id.clone();
    let p = w.spends(w.withdraw(&id, 300)).await.unwrap();
    assert_eq!((p.entry(), w.proofs()), ("mtxPoolWithdraw".into(), 1));
    let text = |v: &Value| v.as_str().map_or_else(|| v.to_string(), str::to_owned);
    let m = &p.t.message;
    assert_eq!(text(&m["amount"]), "300");
    assert_eq!(text(&m["fee"]), "0");
    assert_eq!(text(&m["relayer"]), hex(&LANE));
    assert_eq!(text(&m["recipient"]), hex(&OTHER));
    let row = p.t.pqz_pool.get().unwrap();
    let Ends::FirstSpend {
        w: paid,
        event,
        fee,
        recipient,
        ..
    } = &row.ends
    else {
        panic!("{:?}", row.ends)
    };
    assert_eq!((*paid, *event, *fee, *recipient), (300, 1, 0, OTHER));
    assert_eq!(row.class, Class::FirstSpend);
    let shown = |n: &str| {
        p.review()
            .into_iter()
            .find(|f| f.name == n)
            .map(|f| f.value)
    };
    assert_eq!(shown("change").as_deref(), Some("100"));
    assert!(shown("self-relay").is_some());
}

/// PQP-0092: a hidden payout is proved for the request's payee under its bundle's key; the record it ends by has no amount.
#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_payout_is_proved_for_the_key_its_bundle_names() {
    use super::super::fixture::{row, vectors, SET};
    let mut w = World::payee(false).await;
    w.one_step();
    w.sim.paid(400, false, (1, 5));
    w.land();
    let mut r = w.withdraw(&one(&w.scan().await).id.clone(), 300);
    let all = vectors(&format!("pqz-pool/{SET}/requests.json"));
    let mut q = row(&all["requests"], "genuine/registry")["fields"].clone();
    q["token"] = low(TOKEN).into();
    q["chainUid"] = hex(&token().chain_uid).into();
    // the vector's key bytes are filler: a payout needs a key the lattice encryption takes
    let pk = wallet(PAYEE).pqz_key(0, 0).unwrap().pk();
    let hash = scaas_ua::key_hash_of(0x0142, &pk).unwrap().unwrap();
    q["bundle"]["pqzKey"] = hex(&pk).into();
    q["bundle"]["pqzKeyHash"] = hex(&hash).into();
    r.payout = PqzAnonPayout::Hidden {
        request: q.to_string(),
    };
    let p = w.spends(r).await.unwrap();
    assert_eq!((p.entry(), w.proofs()), ("mtxPoolWithdrawHidden".into(), 1));
    let row = p.t.pqz_pool.get().unwrap();
    let Ends::FirstSpend { w: paid, event, .. } = &row.ends else {
        panic!("{:?}", row.ends)
    };
    assert_eq!((*paid, *event), (0, 1));
}

/// PQP-0093, PQP-0116: each refused before any proof, beside the control of the first test.
#[tokio::test(flavor = "multi_thread")]
async fn a_withdraw_is_refused_before_its_proof() {
    let mut w = World::payee(false).await;
    w.sim.paid(400, false, (1, 5));
    w.land();
    let id = one(&w.scan().await).id.clone();
    let of = |edit: &dyn Fn(&mut PqzAnonWithdraw)| {
        let mut r = w.withdraw(&id, 300);
        edit(&mut r);
        r
    };
    let none = PqzAnonNoteId::Deposit { deposit_no: 77 };
    for (what, r, e) in [
        (
            "not shown the link",
            of(&|r| r.by = own(false)),
            "ConfirmationMissing",
        ),
        (
            "above the note",
            of(&|r| r.amount = "401".into()),
            "Argument",
        ),
        ("no such note", of(&|r| r.note = none.clone()), "Argument"),
        (
            "a chosen change of the wallet's own",
            of(&|r| r.change = Some("100".into())),
            "Argument",
        ),
        ("no last block", of(&|r| r.valid_blocks = 0), "Argument"),
        (
            "a list given here",
            of(&|r| {
                r.scan.asp = Some(PqzAnonAspLists {
                    limit: 1,
                    lists: vec![],
                })
            }),
            "Argument",
        ),
        (
            "no gateway",
            of(&|r| {
                r.by = PqzAnonCarrier::Relayer {
                    relayer: PqzAnonRelayer {
                        relayer: hex(&LANE),
                        fee_recipient: hex(&[0; 32]),
                        fee: "0".into(),
                        fee_b: None,
                        fee_l: None,
                    },
                }
            }),
            "SubmitPathNone",
        ),
        (
            "a hidden payout with no bundle",
            of(&|r| {
                r.payout = PqzAnonPayout::Hidden {
                    request: "{}".into(),
                }
            }),
            "Argument",
        ),
    ] {
        assert_eq!(code(w.spends(r).await), e, "{what}");
    }
    assert_eq!(w.proofs(), 0);
}

/// CLI-SDK-0010: the reads do not depend on the note, nor on whether there is such a note.
#[tokio::test(flavor = "multi_thread")]
async fn the_reads_name_no_note() {
    let mut w = World::payee(false).await;
    for k in [5, 6] {
        w.sim.paid(400, false, (1, k));
    }
    w.land();
    let notes = w.scan().await.notes;
    let mut seen = vec![];
    let none = PqzAnonNoteId::Deposit { deposit_no: 77 };
    for id in [&notes[0].id, &notes[1].id, &none] {
        w.asked();
        // above both notes: refused where the note is first looked at
        assert_eq!(code(w.spends(w.withdraw(id, 401)).await), "Argument");
        seen.push(w.asked());
    }
    assert!(!seen[0].is_empty());
    assert_eq!(seen[0], seen[1]);
    assert_eq!(seen[0], seen[2]);
}

/// PQP-0093: whom the proof is made for.
#[test]
fn a_carrier_names_every_fee_the_payout_owes() {
    let t = PqzPoolToken {
        relayers: vec![LANE],
        fee_min: PqzPoolFeeMin {
            fee: Some(5),
            fee_a: Some(6),
            fee_b: Some(7),
            fee_l: Some(8),
            ..Default::default()
        },
        release_margin_blocks: 3,
        token: String::new(),
        design: "pqz".into(),
        fee0_entries: vec![],
    };
    let to = [0xfe; 32];
    let all = [("g".to_owned(), to, t)];
    let by = |r: [u8; 20], fee_b: Option<&str>| PqzAnonCarrier::Relayer {
        relayer: PqzAnonRelayer {
            relayer: hex(&r),
            fee_recipient: hex(&to),
            fee: "9".into(),
            fee_b: fee_b.map(Into::into),
            fee_l: None,
        },
    };
    let (o, gateway) = carried(&by(LANE, None), &all, Form::Public, false).unwrap();
    assert_eq!(
        (o.relayer, o.fees.fee, o.margin, gateway),
        (LANE, 9, 3, true)
    );
    let of = |c: &PqzAnonCarrier, f, link| code(carried(c, &all, f, link));
    assert_eq!(of(&by(LANE, Some("7")), Form::TwoStep, false), "ok");
    assert_eq!(of(&by(LANE, None), Form::TwoStep, false), "Argument");
    assert_eq!(of(&by(LANE, Some("7")), Form::Public, false), "Argument");
    assert_eq!(of(&by(LANE, None), Form::Public, true), "Argument");
    assert_eq!(
        of(&by([1; 20], None), Form::Public, false),
        "SubmitPathNone"
    );
    let mut other = by(LANE, None);
    if let PqzAnonCarrier::Relayer { relayer } = &mut other {
        relayer.fee_recipient = hex(&[1; 32]);
    }
    assert_eq!(of(&other, Form::Public, false), "Argument");
    assert_eq!(of(&own(true), Form::Public, false), "ok");
    assert_eq!(of(&own(false), Form::Public, false), "ConfirmationMissing");
    assert_eq!(of(&own(true), Form::TwoStep, false), "Argument");
    assert_eq!(Form::TwoStep.first(), Priced::StepA);
}
