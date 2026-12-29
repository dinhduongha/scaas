// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 31's rules, each refusal beside its accepted twin. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::ops::Why;
use super::*;

const LANE: [u8; 20] = [0x11; 20];
const TO: W = [0x22; 32];

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}
/// `fee` 2, `feeHidden` 5, `feeA` 3, `feeB` 1, `feeL` 4; the margin 6.
fn said(door: &str, lane: u8) -> Announced {
    let t = PqzPoolToken {
        token: String::new(),
        design: "pqz".into(),
        relayers: vec![[lane; 20], [lane ^ 0x80; 20]],
        fee_min: PqzPoolFeeMin {
            fee: Some(2),
            fee_hidden: Some(5),
            fee_a: Some(3),
            fee_b: Some(1),
            fee_l: Some(4),
        },
        release_margin_blocks: 6,
        fee0_entries: vec![],
    };
    (door.into(), TO, t)
}
fn fees(fee: u64, fee_b: Option<u64>, fee_l: Option<u64>) -> Fees {
    Fees { fee, fee_b, fee_l }
}

#[test]
fn fee_minimum_selected_by_entry() {
    let one = [said("a", 0x11)];
    let of = |e, owed: &[Priced]| offers(&one, e, owed).unwrap()[0].fees;
    use Priced::*;
    assert_eq!(of(Withdraw, &[]), fees(2, None, None));
    assert_eq!(of(Withdraw, &[Link]), fees(2, None, Some(4)));
    assert_eq!(of(WithdrawHidden, &[]), fees(5, None, None));
    assert_eq!(of(StepA, &[StepB, Link]), fees(3, Some(1), Some(4)));
    let o = &offers(&one, Withdraw, &[]).unwrap()[0];
    assert_eq!((o.relayer, o.fee_recipient, o.margin), (LANE, TO, 6));
}

#[test]
fn a_gateway_that_cannot_take_the_whole_operation_is_no_path() {
    let ok = said("b", 0x12);
    let try_with = |f: fn(&mut Announced)| {
        let mut a = said("a", 0x11);
        f(&mut a);
        let l = offers(&[a, ok.clone()], Priced::StepA, &[Priced::StepB]).unwrap();
        l.into_iter().map(|o| o.door).collect::<Vec<_>>()
    };
    assert_eq!(try_with(|_| {}), ["a", "b"]);
    assert_eq!(try_with(|a| a.2.fee_min.fee_a = None), ["b"]);
    assert_eq!(try_with(|a| a.2.fee_min.fee_b = None), ["b"]);
    // no minimum of an entry that is not owed is asked
    assert_eq!(try_with(|a| a.2.fee_min.fee_l = None), ["a", "b"]);
    assert_eq!(try_with(|a| a.2.relayers.clear()), ["b"]);
    assert_eq!(try_with(|a| a.1 = [0; 32]), ["b"]);
    let free = try_with(|a| {
        a.1 = [0; 32];
        (a.2.fee_min.fee_a, a.2.fee_min.fee_b) = (Some(0), Some(0));
    });
    assert_eq!(free, ["a", "b"]);
    assert_eq!(code(offers(&[], Priced::Withdraw, &[])), "SubmitPathNone");
}

#[test]
fn the_callers_inputs_replace_the_announced_ones() {
    let mut l = [said("a", 0x11), said("b", 0x12), said("c", 0x13)];
    l[1].2.fee_min.fee = Some(6);
    l[2].2.fee_min.fee = None;
    let list = offers(&l, Priced::Withdraw, &[Priced::Link]).unwrap();
    let first = list[0].clone();
    let go = |by: Override| chosen(&first, &by, &list, &l);
    // another gateway's lane alone: at that gateway's own fees; a gateway that takes no such entry is no path
    let lane = |b: u8| {
        go(Override {
            relayer: Some([b; 20]),
            fees: None,
        })
    };
    assert_eq!(lane(0x12).unwrap().fees, fees(6, None, Some(4)));
    assert_eq!(lane(0x92).unwrap().relayer, [0x92; 20]);
    assert_eq!(code(lane(0x13)), "SubmitPathNone");
    assert_eq!(go(Override::default()).unwrap(), first);
    let r = go(Override {
        relayer: Some([0x12; 20]),
        fees: Some(fees(9, None, Some(8))),
    })
    .unwrap();
    assert_eq!((r.door.as_str(), r.relayer), ("b", [0x12; 20]));
    assert_eq!(r.fees, fees(9, None, Some(8)));
    // a lane of no gateway: the bytes would have no place to go
    let nobody = Override {
        relayer: Some([0x77; 20]),
        fees: None,
    };
    assert_eq!(code(go(nobody)), "SubmitPathNone");
    for f in [
        fees(9, None, None),
        fees(9, Some(1), Some(8)),
        fees(u64::MAX, None, Some(8)),
    ] {
        let by = Override {
            relayer: None,
            fees: Some(f),
        };
        let want = if f.fee == u64::MAX { "ok" } else { "Argument" };
        assert_eq!(code(go(by)), want, "{f:?}");
    }
}

#[test]
fn child_bound_includes_the_release_margin() {
    assert_eq!(child_least(100, 6).unwrap(), 106);
    assert_eq!(code(child_bound(100, 106, 6)), "ok");
    assert_eq!(code(child_bound(100, 105, 6)), "Argument");
    assert_eq!(code(child_bound(100, 100, 6)), "Argument");
    // a gateway that announces none
    assert_eq!(code(child_bound(100, 100, 0)), "Argument");
    assert_eq!(code(child_bound(100, 101, 0)), "ok");
    assert_eq!(code(child_least(u64::MAX, 6)), "Argument");
}

/// The plan's figures: `v = 100`, `fee = 2`, `feeB = 1`, `feeL = 3`, `w = 87`, `q = 7`.
#[test]
fn chosen_change_refused_when_a_fee_changes_it() {
    let a = Amounts {
        v: 100,
        w: 87,
        q: Some(7),
    };
    let f = fees(2, Some(1), Some(3));
    assert_eq!(a.change(&f).unwrap(), 7);
    for f in [
        fees(3, Some(1), Some(3)),
        fees(2, Some(2), Some(3)),
        fees(2, Some(1), Some(4)),
        fees(1, Some(1), Some(3)),
    ] {
        assert_eq!(code(a.change(&f)), "Argument", "{f:?}");
        // the kept one says what is left
        let kept = Amounts { q: None, ..a };
        assert_eq!(kept.change(&f).unwrap(), 13 - f.total().unwrap());
    }
    let over = Amounts {
        v: 90,
        w: 87,
        q: None,
    };
    assert_eq!(code(over.change(&f)), "Argument");
    assert_eq!(code(a.change(&fees(u64::MAX, Some(1), None))), "Argument");
    // a revision, of one or of both; its own arithmetic holds too
    let dearer = fees(5, None, None);
    let b = Amounts {
        v: 100,
        w: 91,
        q: Some(7),
    };
    assert_eq!(b.change(&fees(2, None, None)).unwrap(), 7);
    let see = |q, w| b.revised(q, w).and_then(|r| r.change(&dearer));
    assert_eq!(see(Some(4), None).unwrap(), 4);
    assert_eq!(see(None, Some(88)).unwrap(), 7);
    assert_eq!(see(Some(5), Some(90)).unwrap(), 5);
    assert_eq!(code(see(Some(6), Some(90))), "Argument");
    assert_eq!(code(b.revised(None, None)), "Argument");
    let plain = Amounts { q: None, ..b };
    assert_eq!(code(plain.revised(Some(4), None)), "Argument");
}

fn tried(tx: Tx, door: &str, job: Job, end: End) -> Tried {
    Tried {
        tx,
        door: Some(door.into()),
        job,
        end,
        until: Some(100),
    }
}

#[test]
fn the_next_attempt_goes_to_the_next_free_relayer() {
    let l = [said("a", 1), said("b", 2), said("c", 3)];
    let l = offers(&l, Priced::Withdraw, &[]).unwrap();
    let at = |t: &[Tried]| match next(Tx::First, t, &l, Ask::NextRelayer) {
        Ok(Next::Relayer(o)) => o.door.clone(),
        Ok(Next::Own) => "own".into(),
        Err(e) => e.code().into(),
    };
    let t = |d, j| tried(Tx::First, d, j, End::Live);
    assert_eq!(at(&[]), "a");
    assert_eq!(at(&[t("a", Job::Refused)]), "b");
    assert_eq!(at(&[t("a", Job::Held)]), "b");
    assert_eq!(at(&[t("a", Job::Held), t("b", Job::Held)]), "c");
    // each was given one, whatever it answered: nothing is built
    let refused = [t("a", Job::Refused), t("b", Job::Held), t("c", Job::Held)];
    assert_eq!(at(&refused), "NoFreeRelayer");
    let all = [t("a", Job::Held), t("b", Job::Held), t("c", Job::Held)];
    assert_eq!(at(&all), "NoFreeRelayer");
    // one expired there: its relayer holds nothing more
    let gone = tried(Tx::First, "a", Job::Held, End::Expired);
    assert_eq!(at(&[gone, t("b", Job::Held), t("c", Job::Held)]), "a");
    let gone = tried(Tx::First, "a", Job::Refused, End::Expired);
    assert_eq!(at(&[gone, t("b", Job::Held), t("c", Job::Held)]), "a");
    // the refusal names the first block one is free at: a relayer's last attempt, the least of the relayers'
    let until = |d, until| Tried {
        until: Some(until),
        ..t(d, Job::Refused)
    };
    let all = [
        until("a", 90),
        until("b", 80),
        until("c", 85),
        until("a", 70),
        until("b", 95),
    ];
    for (what, tx, sent) in [
        ("a first spend's", Tx::First, Tx::First),
        ("a continuation's", Tx::StepB, Tx::StepB),
        ("a first spend's by its continuations", Tx::First, Tx::StepB),
    ] {
        let all = all.clone().map(|t| Tried { tx: sent, ..t });
        let r = next(tx, &all, &l, Ask::NextRelayer);
        assert!(
            matches!(r, Err(SdkError::NoFreeRelayer(Some(86)))),
            "{what}: {r:?}"
        );
    }
    // the user's own account is none of the list, and only on its word
    let own = |linked| next(Tx::First, &all, &l, Ask::Own { linked });
    assert_eq!(own(true).unwrap(), Next::Own);
    assert_eq!(code(own(false)), "ConfirmationMissing");
}

#[test]
fn a_dead_job_builds_no_first_spend_and_ends_no_obligation() {
    let l = offers(&[said("a", 1), said("b", 2)], Priced::Withdraw, &[]).unwrap();
    let go = |tx, t: &[Tried], ask| code(next(tx, t, &l, ask));
    let r = Ask::NextRelayer;
    let own = Ask::Own { linked: true };
    // the reading frees no relayer: the next one is built for, or none until the attempt expired at its bound
    let one = offers(&[said("a", 1)], Priced::Withdraw, &[]).unwrap();
    let b = |end| [tried(Tx::StepB, "a", Job::Dead, end)];
    let at = |end| code(next(Tx::StepB, &b(end), &one, r));
    assert_eq!(at(End::Live), "NoFreeRelayer");
    assert_eq!(at(End::Expired), "ok");
    let dead = tried(Tx::First, "a", Job::Dead, End::Live);
    let refused = tried(Tx::First, "b", Job::Refused, End::Live);
    assert_eq!(go(Tx::First, std::slice::from_ref(&refused), r), "ok");
    assert_eq!(go(Tx::First, std::slice::from_ref(&dead), r), "Argument");
    assert_eq!(go(Tx::First, &[dead, refused], r), "Argument");
    // a self-relay takes the same gate; the job of a later transaction counts for the first spend
    let b = tried(Tx::StepB, "a", Job::Dead, End::Live);
    assert_eq!(go(Tx::First, std::slice::from_ref(&b), own), "Argument");
    assert_eq!(go(Tx::StepB, std::slice::from_ref(&b), r), "ok");
    assert_eq!(go(Tx::StepB, &[b], own), "ok");
    // ended on the chain
    for end in [End::Landed, End::Consumed(Why::AnotherSpend)] {
        let t = tried(Tx::First, "a", Job::Refused, end);
        assert_eq!(go(Tx::First, std::slice::from_ref(&t), own), "Argument");
        // the parent landed: its step B is owed
        assert_eq!(go(Tx::StepB, &[t], r), "ok");
    }
    let l2 = tried(Tx::Link, "a", Job::Held, End::LandedByAnAttempt);
    assert_eq!(go(Tx::Link, &[l2], r), "Argument");
}

#[test]
fn a_new_fee_is_confirmed_again_unless_the_list_was() {
    let o = &offers(&[said("a", 1)], Priced::Withdraw, &[]).unwrap()[0];
    let (same, other) = (fees(2, None, None), fees(1, None, None));
    assert!(!asks_again(&same, true, o));
    assert!(asks_again(&other, true, o));
    assert!(asks_again(&same, false, o));
}

#[test]
fn every_quote_above_the_committed_fee_names_the_state_and_its_exits() {
    use Exit::*;
    let l = [said("a", 1), said("b", 2)];
    let of = |committed, offchain| continues(&l, Priced::Link, committed, offchain).unwrap();
    // paid what was committed, not the lower quote
    match of(5, false) {
        Continues::By(l) => {
            assert_eq!(l.len(), 2);
            assert!(l.iter().all(|o| o.fees.fee == 5));
        }
        x => panic!("{x:?}"),
    }
    assert!(matches!(of(4, true), Continues::By(_)));
    let below = Continues::FeeBelowEveryQuote;
    assert_eq!(
        of(3, false),
        below(&[RecipientsAccount, NamedAccount, Wait])
    );
    assert_eq!(of(3, true), below(&[RecipientsAccount, NamedRelayer, Wait]));
    let none = continues(&[], Priced::Link, 9, false).unwrap();
    assert!(matches!(none, Continues::FeeBelowEveryQuote(_)));
}
