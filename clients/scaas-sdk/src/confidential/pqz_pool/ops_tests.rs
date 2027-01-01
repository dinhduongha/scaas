// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 26: what ends a pool row, each fact beside the read that differs in one value, and what a call on it
//! answers. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::*;
use crate::op::row::pqz::Lane;

const UNTIL: u64 = 50;
const KEY: W = [1; 32];
const ME: W = [2; 32];

fn row(class: Class, ends: Ends) -> PoolRow {
    PoolRow {
        class,
        group: "g".into(),
        path: Path::Gateway,
        relayer: None,
        door: None,
        ends,
        from: (0, 0),
        until: Some(UNTIL),
        n: 0,
        fee: 0,
        owes: (false, false),
        dead: false,
        variants: vec![],
    }
}
fn d(n: u8) -> Digest {
    vec![n; 64]
}
/// A public withdraw of 91 with fee 2, or a hidden one, whose record holds no amount.
fn attempt(salt: u8, w: u64) -> PoolRow {
    let ends = Ends::FirstSpend {
        key: KEY,
        event: 1,
        salt: [salt; 16],
        w,
        fee: 2,
        recipient: ME,
        change: d(salt),
    };
    row(Class::FirstSpend, ends)
}
fn spent(salt: u8, w: u64) -> Spent {
    Spent {
        key: KEY,
        event: 1,
        salt: [salt; 16],
        w,
        fee: 2,
        recipient: None,
        change: d(salt),
    }
}
fn at(block: u64, spends: Vec<Spent>) -> Final {
    Final {
        first: block,
        block,
        spends,
        ..Final::default()
    }
}
fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}

#[test]
fn landed_only_with_the_records_own_values() {
    let r = attempt(7, 91);
    let see = |s: Spent| r.at(&at(1, vec![s])).unwrap();
    assert_eq!(see(spent(7, 91)), End::Landed);
    let another = End::Consumed(Why::AnotherSpend);
    let change = |f: fn(&mut Spent)| {
        let mut s = spent(7, 91);
        f(&mut s);
        see(s)
    };
    assert_eq!(change(|s| s.salt[0] ^= 1), another);
    assert_eq!(change(|s| s.change[63] ^= 1), another);
    assert_eq!(change(|s| s.w = 90), another);
    assert_eq!(change(|s| s.fee = 3), another);
    assert_eq!(change(|s| s.recipient = Some([9; 32])), another);
    assert_eq!(change(|s| s.recipient = Some(ME)), End::Landed);
    assert_eq!(change(|s| s.event = 3), another);
    // another note's spend says nothing of this one
    assert_eq!(change(|s| s.key = [8; 32]), End::Live);
}

#[test]
fn a_creator_withdraw_behind_the_depositors_ragequit_is_revoked_never_landed() {
    let mut s = spent(7, 91);
    s.event = 2;
    let r = attempt(7, 91);
    assert_eq!(r.at(&at(1, vec![s])).unwrap(), End::Consumed(Why::Revoked));
    // the ragequit's own row, then one of another wallet of the depositor
    let own = |salt| {
        let ends = Ends::Ragequit {
            key: KEY,
            salt: [salt; 16],
        };
        let mut s = spent(7, 0);
        s.event = 2;
        row(Class::Ragequit, ends).at(&at(1, vec![s])).unwrap()
    };
    assert_eq!(own(7), End::Landed);
    assert_eq!(own(6), End::Consumed(Why::AnotherSpend));
}

/// PQP-0116's pin: a hidden and a public attempt on one note, each landing in turn; one read ends both.
#[test]
fn two_attempts_on_one_note_end_by_one_read() {
    let (hidden, public) = (attempt(3, 0), attempt(4, 91));
    let both = |s: Spent| {
        let f = at(1, vec![s]);
        (hidden.at(&f).unwrap(), public.at(&f).unwrap())
    };
    let lost = End::Consumed(Why::AnotherSpend);
    assert_eq!(both(spent(3, 0)), (End::Landed, lost));
    assert_eq!(both(spent(4, 91)), (lost, End::Landed));
    // `CREATOR` with β = 1: equal amounts and fees prove one change leaf, the salt tells them apart
    let mut s = spent(3, 91);
    s.change = d(4);
    assert_eq!(public.at(&at(1, vec![s])).unwrap(), lost);
}

#[test]
fn past_its_block_a_row_expires_and_not_at_it() {
    let r = attempt(7, 91);
    assert_eq!(r.at(&at(UNTIL, vec![])).unwrap(), End::Live);
    assert_eq!(r.at(&at(UNTIL + 1, vec![])).unwrap(), End::Expired);
    // a record there wins over the bound
    let f = at(UNTIL + 1, vec![spent(7, 91)]);
    assert_eq!(r.at(&f).unwrap(), End::Landed);
    // a ragequit too: nothing of it on the chain, it ends by its block alone
    let salt = [7; 16];
    let r2 = row(Class::Ragequit, Ends::Ragequit { key: KEY, salt });
    assert_eq!(r2.at(&at(UNTIL, vec![])).unwrap(), End::Live);
    assert_eq!(r2.at(&at(UNTIL + 1, vec![])).unwrap(), End::Expired);
    let mut unbound = r;
    unbound.until = None;
    assert_eq!(unbound.at(&at(u64::MAX, vec![])).unwrap(), End::Live);
}

#[test]
fn a_continuation_ends_on_its_own_entry() {
    let of = |event| row(Class::Continuation, Ends::Continuation { key: KEY, event });
    let log = |events: &[u8]| {
        let l = events.iter().map(|e| Spent {
            event: *e,
            ..spent(7, 0)
        });
        at(1, l.collect())
    };
    let by = End::LandedByAnAttempt;
    assert_eq!(of(4).at(&log(&[3])).unwrap(), End::Live);
    assert_eq!(of(4).at(&log(&[3, 5])).unwrap(), End::Live);
    assert_eq!(of(4).at(&log(&[3, 5, 4])).unwrap(), by);
    assert_eq!(of(5).at(&log(&[3, 5])).unwrap(), by);
    // the taxed form paid it
    let other = End::Consumed(Why::AnotherSpend);
    assert_eq!(of(5).at(&log(&[3, 6])).unwrap(), other);
    // the parent's own row reads its entry, not the later ones
    let mut a = attempt(7, 0);
    if let Ends::FirstSpend { event, .. } = &mut a.ends {
        *event = 3;
    }
    assert_eq!(a.at(&log(&[3, 5, 4])).unwrap(), End::Landed);
    // another install spent the note with a second auditor
    let other = End::Consumed(Why::AnotherSpend);
    for e in [7, 9] {
        assert_eq!(a.at(&log(&[e])).unwrap(), other);
    }
    // an event of a later release stops the read
    assert_eq!(code(a.at(&log(&[3, 11]))), "PoolSpendEventUnknown");
}

#[test]
fn a_step_two_by_its_leaf() {
    let r = row(
        Class::StepTwo,
        Ends::StepTwo {
            deposit_no: 4,
            leaf: d(9),
        },
    );
    let f = |no, leaf| Final {
        block: 1,
        deposits: vec![Deposit {
            no,
            depositor: ME,
            salt: [0; 16],
            commitment: d(1),
            leaf,
        }],
        ..Final::default()
    };
    assert_eq!(r.at(&f(4, Some(d(9)))).unwrap(), End::Landed);
    assert_eq!(r.at(&f(4, None)).unwrap(), End::Live);
    assert_eq!(r.at(&f(5, Some(d(9)))).unwrap(), End::Live);
    let lost = End::Consumed(Why::AnotherSpend);
    assert_eq!(r.at(&f(4, Some(d(8)))).unwrap(), lost);
    // its record was read at the first run's block, whatever block the last run was at: it may have landed since
    let mut r = r;
    r.until = Some(500);
    for (first, want) in [(500, End::Live), (501, End::Expired)] {
        let mut f = f(4, None);
        (f.first, f.block) = (first, 1_000);
        assert_eq!(r.at(&f).unwrap(), want, "read at {first}");
    }
}

#[test]
fn a_public_deposit_by_its_nonce_and_its_record() {
    let r = row(
        Class::PublicDeposit,
        Ends::PublicDeposit {
            depositor: ME,
            batch: [0; 32],
            nonce: U256::from(3).to_be_bytes(),
            salt: [7; 16],
            commitment: d(5),
        },
    );
    let f = |next: u64, salt| Final {
        block: 1,
        deposits: vec![Deposit {
            no: 0,
            depositor: ME,
            salt: [salt; 16],
            commitment: d(5),
            leaf: Some(d(1)),
        }],
        nonces: vec![
            (ME, U256::from(1), U256::from(99)),
            (ME, U256::ZERO, U256::from(next)),
        ],
        ..Final::default()
    };
    assert_eq!(r.at(&f(4, 7)).unwrap(), End::Landed);
    assert_eq!(r.at(&f(4, 8)).unwrap(), End::Consumed(Why::Nonce));
    assert_eq!(r.at(&f(3, 8)).unwrap(), End::Live);
    // a read without its nonce decides nothing
    assert_eq!(code(r.at(&at(1, vec![]))), "Internal");
}

/// PQP-0116's pins: the root posted again while it is in the ring; its nonce taken by another operation; pushed out.
#[test]
fn an_asp_root_by_its_sequence() {
    let r = row(
        Class::AspRoot,
        Ends::AspRoot {
            asp: ME,
            batch: [0; 32],
            nonce: U256::from(3).to_be_bytes(),
            root: d(9),
            seq: 31,
        },
    );
    // the ring after `now` posts, `d(9)` at each sequence of `ours`
    let f = |next: u64, now: u64, ours: &[u64]| {
        let mut roots = vec![d(0); 30];
        for s in 1..=now {
            roots[((s - 1) % 30) as usize] = if ours.contains(&s) { d(9) } else { d(1) };
        }
        let f = Final {
            block: 1,
            nonces: vec![(ME, U256::ZERO, U256::from(next))],
            asp_roots: roots,
            asp_seq: now,
            ..Final::default()
        };
        r.at(&f).unwrap()
    };
    assert_eq!(f(4, 32, &[32]), End::Landed);
    assert_eq!(f(4, 40, &[20, 32]), End::Landed);
    assert_eq!(f(3, 32, &[20]), End::Live);
    let earlier = End::Consumed(Why::RootByAnEarlierPost);
    assert_eq!(f(4, 31, &[31]), earlier);
    assert_eq!(f(4, 32, &[20]), earlier);
    let out = End::Consumed(Why::NotInTheWindow);
    assert_eq!(f(4, 62, &[32]), out);
    assert_eq!(f(4, 61, &[32]), End::Landed);
    // an empty slot is no post
    assert_eq!(f(4, 0, &[]), out);
}

#[test]
fn a_multi_transaction_step_is_one_operation() {
    use End::*;
    let two = [Tx::First, Tx::StepB, Tx::Link];
    let lost = Consumed(Why::AnotherSpend);
    let see = |r: &[(Tx, End)]| over(r, &two);
    assert_eq!(see(&[(Tx::First, Live)]), OpEnd::Open);
    assert_eq!(see(&[(Tx::First, Expired), (Tx::First, Live)]), OpEnd::Open);
    assert_eq!(see(&[(Tx::First, Expired), (Tx::First, lost)]), OpEnd::Over);
    // one transaction landed is not the operation
    assert_eq!(see(&[(Tx::First, Landed)]), OpEnd::Open);
    let b = (Tx::StepB, LandedByAnAttempt);
    assert_eq!(see(&[(Tx::First, Landed), b, b]), OpEnd::Open);
    // a continuation is owed past every attempt's bound
    let l = |e| [(Tx::First, Landed), b, (Tx::Link, e)];
    assert_eq!(see(&l(Expired)), OpEnd::Open);
    assert_eq!(see(&l(LandedByAnAttempt)), OpEnd::Landed);
    assert_eq!(
        over(&[(Tx::First, Landed), (Tx::StepB, lost)], &two[..2]),
        OpEnd::Landed
    );
    assert_eq!(
        row(
            Class::Continuation,
            Ends::Continuation { key: KEY, event: 6 }
        )
        .tx(),
        Tx::StepB
    );
    assert_eq!(attempt(1, 1).tx(), Tx::First);
}

#[test]
fn a_relayer_bound_row_goes_to_its_relayer_alone() {
    let mut r = attempt(7, 91);
    r.relayer = Some([5; 20]);
    r.door = Some("a".into());
    let ask = |r: &PoolRow, to, door, linked| code(resend(r, to, door, linked));
    assert_eq!(ask(&r, Path::Gateway, Some("a"), false), "ok");
    assert_eq!(ask(&r, Path::Gateway, Some("b"), true), "Argument");
    assert_eq!(ask(&r, Path::Gateway, None, true), "Argument");
    assert_eq!(ask(&r, Path::SelfRelay, None, true), "Argument");
    assert_eq!(ask(&r, Path::Submitter, None, true), "Argument");
    // the user's own account: its transaction again
    r.path = Path::SelfRelay;
    r.door = None;
    assert_eq!(ask(&r, Path::SelfRelay, None, false), "ok");
    assert_eq!(ask(&r, Path::Gateway, Some("a"), true), "Argument");
    // a continuation anyone may send
    let free = row(
        Class::Continuation,
        Ends::Continuation { key: KEY, event: 5 },
    );
    assert_eq!(ask(&free, Path::Gateway, Some("b"), false), "ok");
    assert_eq!(
        ask(&free, Path::SelfRelay, None, false),
        "ConfirmationMissing"
    );
    assert_eq!(ask(&free, Path::SelfRelay, None, true), "ok");
    let mut unbound = attempt(7, 91);
    unbound.relayer = None;
    assert_eq!(ask(&unbound, Path::SelfRelay, None, true), "Argument");
}

/// S3 §2's and §5's table, by class.
#[test]
fn each_class_has_its_paths_and_its_lane() {
    let of = |k, e| Class::of(k, e).unwrap();
    let all = [
        (
            of("pqz", "mtxPoolDepositHidden"),
            "gs",
            Some(Lane::Envelope),
        ),
        (of("pqz", "mtxPoolDepositComplete"), "gjs", None),
        (of("pqz", "mtxPoolWithdraw"), "gs", None),
        (of("pqz", "mtxPoolWithdrawHidden"), "gs", None),
        (of("pqz", "mtxPoolWithdrawStepA"), "gs", None),
        (of("pqz", "mtxPoolWithdrawStepB"), "gs", None),
        (of("pqz", "mtxPoolLink"), "gs", None),
        (of("pqz", "mtxPoolRagequit"), "gjs", None),
        (of("pqz", "mtxPoolDepositPublic"), "gjs", Some(Lane::Ua)),
        (of("pqz", "mtxPoolPostAspRoot"), "gjs", Some(Lane::Ua)),
        (of("native", "poolExclude"), "s", None),
        (
            of("gov_router", "mtxPqzPoolExclude"),
            "gs",
            Some(Lane::Router),
        ),
        (of("registry", "setPaymentKemKey"), "s", None),
        (of("registry", "setPaymentRequest"), "s", None),
    ];
    for (c, paths, lane) in all {
        for (p, k) in [
            (Path::Gateway, 'g'),
            (Path::Submitter, 'j'),
            (Path::SelfRelay, 's'),
        ] {
            assert_eq!(c.paths().contains(&p), paths.contains(k), "{c:?} {p:?}");
        }
        assert_eq!(c.lane(), lane, "{c:?}");
        assert_eq!(c.commits_at_request(), c == Class::Ragequit);
    }
    // the other pool's entries of the same names
    assert_eq!(Class::of("zether", "mtxPoolWithdraw"), None);
    assert_eq!(Class::of("gov_router", "mtxZetherPoolExclude"), None);
}

#[test]
fn a_kept_row_reads_back_and_names_no_opening() {
    let r = attempt(7, 91);
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(serde_json::from_value::<PoolRow>(v.clone()).unwrap(), r);
    // CLI-SDK-0002: nor which record is the wallet's in a log line
    assert_eq!(format!("{:?}", r.ends), "Ends");
    let mut more = v;
    more["rho"] = "0x".into();
    assert!(serde_json::from_value::<PoolRow>(more).is_err());
    assert_ne!(group().unwrap(), group().unwrap());
}

/// A self-relayed transaction was never posted: no gateway is named for a job of it.
#[test]
fn a_self_relayed_row_names_no_gateway() {
    let row = PoolRow {
        door: Some("a".into()),
        ..attempt(1, 91)
    };
    let own = crate::op::SubmitPath::SelfRelay {
        payer: crate::op::KeyRef::Native {
            seed: "s".into(),
            network: "evm".into(),
            index: 0,
        },
    };
    let sent = row.sent_by(&own);
    assert_eq!((sent.path, sent.door), (Path::SelfRelay, None));
    let sent = row.sent_by(&crate::op::SubmitPath::Gateway);
    assert_eq!(
        (sent.path, sent.door.as_deref()),
        (Path::Gateway, Some("a"))
    );
}
