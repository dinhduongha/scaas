// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L4 Tasks 19 and 20: §10's pins and PQP-0098's, each figure asserted. The longest proofs of the three sets are the spec's
//! (Cauchy, step 2); the transaction's figures are the SCaaS testnet fixture's. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::*;

const N2048: usize = 193_362;
const N2304: usize = 206_248;
const N2560: usize = 234_238;
const CAP: u64 = 1 << 24;
const EOA: u16 = 0x0001;
const MLDSA65: u16 = 0x0131;

const CHAIN: Chain = Chain {
    intrinsic: 15_000,
    floor_byte: 64,
    standard_byte: 16,
    slot: 97_920,
    cap: Some(CAP),
    block: 200_000_000,
};
const ASKED: Asked = Asked {
    chain_id: 11_155_111,
    epoch: 1_000,
    valid_until: 1_800_000_000,
    auth: &[],
    margin: 180,
};

fn step2(proof: usize) -> Tx {
    Tx {
        bytes: 772 + pad32(proof) as u64,
        regular: 0,
        state: 0,
        slots: 0,
    }
}

fn ua(index: u16) -> [u8; 32] {
    [index as u8 + 1; 32]
}

/// `m`: a weight and a kind per slot.
fn msig(threshold: u64, m: &[(u64, u16)]) -> Verifier {
    let slot = |(i, (weight, kind)): (usize, &(u64, u16))| Signer {
        index: i as u16,
        ua: ua(i as u16),
        kind: *kind,
        weight: *weight,
    };
    Verifier::Msig {
        version: 1,
        threshold,
        slots: m.iter().enumerate().map(slot).collect(),
    }
}

fn reach_of(v: &Verifier) -> Vec<Reach> {
    let r = |s: &Signer| Reach {
        ua: s.ua,
        path: true,
        sig_max: SIG_MAX_FLOOR,
        request_max_secs: 600,
        valid_max_secs: 3_600,
    };
    v.signers().iter().map(r).collect()
}

fn try_admit(v: &Verifier, tx: &Tx, c: &Chain) -> Result<Admission, Unfit> {
    admit(v, &reach_of(v), &ASKED, tx, c, |_| Some(0))
}

fn worst(v: &Verifier, proof: usize) -> Worst {
    // no cap: the figure itself
    let open = Chain {
        cap: None,
        block: u64::MAX,
        ..CHAIN
    };
    try_admit(v, &step2(proof), &open).unwrap().worst
}

fn flat(n: usize, kind: u16) -> Verifier {
    msig(n as u64, &vec![(1, kind); n])
}

/// No pool exists at `n2816-kmax65536`, so no proof has a bound there; every other set has one.
#[test]
fn a_set_without_a_pool_has_no_proof_bound() {
    let bound = max_proof(Entry::DepositComplete, &Modes::default());
    let pool = !cfg!(feature = "pqz-set-n2816-kmax65536");
    assert_eq!(bound.is_some(), pool);
}

/// §10's floor table: the calldata-only ceiling, one more over, and the attainable quorum.
#[test]
fn the_floor_table_per_set_and_its_attainable_quorum() {
    for (proof, at, floor, next, quorum) in [
        (N2048, 16, 16_044_952, None, 16),
        (N2304, 15, 16_645_016, Some(16_870_296), 15),
        (N2560, 7, 16_632_728, Some(16_858_008), 7),
    ] {
        assert_eq!(worst(&flat(at, MLDSA65), proof).floor, floor);
        assert!(
            try_admit(&flat(at, MLDSA65), &step2(proof), &CHAIN).is_ok(),
            "{at} admitted"
        );
        if let Some(next) = next {
            assert_eq!(worst(&flat(at + 1, MLDSA65), proof).floor, next);
            let r = try_admit(&flat(at + 1, MLDSA65), &step2(proof), &CHAIN);
            assert_eq!(r, Err(Unfit::Over { quorum }), "one more");
        }
    }
    // the ceiling past 16 slots is arithmetic alone
    let sides = |n: u64| step2(N2048).sides(&CHAIN, (3_520 * n, 0)).0;
    assert_eq!((sides(19), sides(20)), (16_720_792, 16_946_072));
}

/// Seven admitted and eight refused at the longest proof, though the measured proof with eight would fit.
#[test]
fn n2560_seven_mldsa65_admitted_eight_refused_even_if_the_measured_proof_fits() {
    let eight = flat(8, MLDSA65);
    assert_eq!(worst(&eight, 230_686).floor, 16_630_680);
    assert!(
        try_admit(&eight, &step2(230_686), &CHAIN).is_ok(),
        "the measured proof's price"
    );
    assert!(try_admit(&eight, &step2(N2560), &CHAIN).is_err());
    assert!(try_admit(&flat(7, MLDSA65), &step2(N2560), &CHAIN).is_ok());
}

fn eoas_then_heavy() -> Vec<(u64, u16)> {
    [[(1, EOA); 8], [(8, MLDSA65); 8]].concat()
}

/// The fixture: 2,041 lists, the worst seven EOAs then one `mldsa65`; with the heavy members first an EOA precedes none.
#[test]
fn slot_order_changes_the_worst_list() {
    let w = worst(&msig(8, &eoas_then_heavy()), N2560);
    assert_eq!((w.lists, w.floor), (2_041, 15_410_072));
    assert!(try_admit(&msig(8, &eoas_then_heavy()), &step2(N2560), &CHAIN).is_ok());
    let first: Vec<_> = eoas_then_heavy().into_iter().rev().collect();
    assert_eq!(worst(&msig(8, &first), N2560).floor, 15_281_048);
}

#[test]
fn cap_crossing_verifier_refused() {
    let light = [vec![(1, EOA)], vec![(1, MLDSA65); 7]].concat();
    let last = [light.clone(), vec![(8, MLDSA65)]].concat();
    assert_eq!(worst(&msig(8, &last), N2560).floor, 16_858_008);
    let r = try_admit(&msig(8, &last), &step2(N2560), &CHAIN);
    assert_eq!(r, Err(Unfit::Over { quorum: 7 }));
    // the control: the heavy member at slot 0
    let first = [vec![(8, MLDSA65)], light].concat();
    assert_eq!(worst(&msig(8, &first), N2560).floor, 16_651_160);
    assert!(
        try_admit(&msig(8, &first), &step2(N2560), &CHAIN).is_ok(),
        "heavy_member_at_slot_0_admitted"
    );
}

#[test]
fn signature_after_the_threshold_never_priced() {
    // threshold 3 over two members of weight 3: one signature, never two
    let w = worst(&msig(3, &[(3, MLDSA65), (3, MLDSA65)]), N2560);
    assert_eq!(
        (w.lists, w.floor),
        (2, step2(N2560).sides(&CHAIN, (3_520, 0)).0)
    );
    // one `mldsa65` reaching the threshold at slot 0, then an EOA: the EOA alone does not reach it
    assert_eq!(worst(&msig(2, &[(2, MLDSA65), (1, EOA)]), N2560).lists, 1);
}

/// 16 of 16 EOAs by the ABI: 15,123,352 at the measured proof, not the registry's budget (16,073,624).
#[test]
fn flat_16_eoa_priced_by_its_abi() {
    assert_eq!(worst(&flat(16, EOA), 230_686).floor, 15_123_352);
}

/// The two sides are each its own list's: many cheap signatures whose checks are dear beside one long one.
#[test]
fn each_side_by_its_own_list() {
    let v = msig(2, &[(1, 0x0108), (1, 0x0108), (2, 0x0133)]);
    let verify = |k: u16| Some(if k == 0x0133 { 10 } else { 1_000_000 });
    let tx = Tx {
        regular: 5_000_000,
        ..step2(N2048)
    };
    let open = Chain { cap: None, ..CHAIN };
    let w = admit(&v, &reach_of(&v), &ASKED, &tx, &open, verify)
        .unwrap()
        .worst;
    let long = 192 + 7_872;
    // one light member then the long one
    assert_eq!(w.floor, tx.sides(&CHAIN, (288 + long, 0)).0);
    assert_eq!(
        w.standard,
        15_000 + 16 * (tx.bytes + 576) + 5_000_000 + 2_000_000,
        "the two light members' checks"
    );
    // the standard side refuses what the floor admits
    let dear = Tx {
        regular: CAP - 4_000_000,
        ..tx
    };
    assert!(matches!(
        admit(&v, &reach_of(&v), &ASKED, &dear, &CHAIN, verify),
        Err(Unfit::Over { .. })
    ));
    assert_eq!(
        admit(&v, &reach_of(&v), &ASKED, &tx, &CHAIN, |_| None),
        Err(Unfit::Unquoted)
    );
}

/// §10's `n2560-kmax16384` step B with both openings and three `mldsa65` members, on the testnet's cap, a lower one and none.
#[test]
fn step_b_respects_profile_and_limits() {
    let tx = Tx {
        bytes: 252_676,
        regular: 7_000_000,
        state: 21_000_000,
        slots: 0,
    };
    let v = flat(3, MLDSA65);
    let w = try_admit(&v, &tx, &Chain { cap: None, ..CHAIN })
        .unwrap()
        .worst;
    assert_eq!(w.floor, 16_862_104);
    assert_eq!(try_admit(&v, &tx, &CHAIN), Err(Unfit::Over { quorum: 2 }));
    let cap = |cap| Chain {
        cap: Some(cap),
        ..CHAIN
    };
    assert!(try_admit(&v, &tx, &cap(16_862_103)).is_err());
    assert!(try_admit(&v, &tx, &cap(16_862_104)).is_ok());
    // each limit on its own: the block against regular and state together
    let block = |block| Chain {
        cap: None,
        block,
        ..CHAIN
    };
    assert!(try_admit(&v, &tx, &block(37_862_104)).is_ok());
    assert!(try_admit(&v, &tx, &block(37_862_103)).is_err());
}

const COMPLETE: Later = Later::Complete {
    assoc_step: 0,
    terminal: false,
    excluded: false,
    rooted: false,
};

/// The contract's budget of new slots and each deduction of its admission table.
#[test]
fn continuation_prices_reachable_slots() {
    let stored = |terminal, excluded, rooted| {
        fresh_slots(Later::Complete {
            assoc_step: 2,
            terminal,
            excluded,
            rooted,
        }) * CHAIN.slot
    };
    assert_eq!(fresh_slots(COMPLETE) * CHAIN.slot, 293_760);
    assert_eq!(stored(false, false, false), 6_952_320);
    assert_eq!(6_952_320 - stored(true, false, false), 195_840);
    assert_eq!(6_952_320 - stored(false, true, false), 6_658_560);
    assert_eq!(
        6_952_320 - stored(false, false, true),
        195_840,
        "64 of the 66 path words"
    );
    let b = |fee, auditor| fresh_slots(Later::StepB { fee, auditor }) * CHAIN.slot;
    assert_eq!((b(false, false), b(true, false)), (195_840, 391_680));
    assert_eq!(b(false, true) - b(false, false), CHAIN.slot);
    let link = |after_step_a, fee, link_fee| {
        fresh_slots(Later::Link {
            after_step_a,
            fee,
            link_fee,
        }) * CHAIN.slot
    };
    assert_eq!(
        (link(true, true, true), link(false, true, true)),
        (391_680, 489_600)
    );
    assert_eq!(link(true, true, true) - link(true, false, false), 293_760);
    assert_eq!(link(true, true, false), 293_760);
}

fn one(entry: Entry, later: Later) -> [Continuation; 1] {
    let tx = Tx {
        bytes: 200_000,
        regular: 7_500_000,
        state: 700_000,
        slots: fresh_slots(later),
    };
    [Continuation {
        entry,
        tx,
        verdict: false,
    }]
}

fn priced(k: &[Continuation], c: &Chain) -> Availability {
    continuations(k, None, &[], &ASKED, c, |_| Some(0))
}

/// The block limit between the totals without and with one slot: refused by name before the first irreversible step; the control has room.
#[test]
fn one_slot_over_the_block_refuses_before_the_first_step() {
    let total = |k: &[Continuation]| {
        let (floor, standard) = k[0].tx.sides(&CHAIN, (0, 0));
        floor.max(standard) + k[0].tx.state(&CHAIN)
    };
    let step1 = Tx {
        bytes: 1_000,
        regular: 0,
        state: 0,
        slots: 0,
    };
    let k = one(Entry::DepositComplete, COMPLETE);
    let (tight, room) = (total(&k) - 1, total(&k));
    let at = |block| Chain { block, ..CHAIN };
    let a = priced(&k, &at(tight));
    let why = Availability::Unavailable {
        entry: "mtxPoolDepositComplete",
        why: None,
    };
    assert_eq!(a, why);
    assert_eq!(
        deposit(&step1, false, &a, &at(tight)).unwrap_err().code(),
        "AnonDepositUnavailable"
    );
    assert!(deposit(&step1, false, &priced(&k, &at(room)), &at(room)).is_ok());
    // the auditor's word of a step B on a token created with an auditor list, and one created without
    let word = |auditor| Later::StepB {
        fee: false,
        auditor,
    };
    let k = one(Entry::StepB, word(true));
    let limit = total(&k) - 1;
    assert_eq!(
        withdraw(&priced(&k, &at(limit))).unwrap_err().code(),
        "AnonContinuationUnfit"
    );
    assert!(withdraw(&priced(&one(Entry::StepB, word(false)), &at(limit))).is_ok());
    // the terminal reservation is admitted at the limit an ordinary one is refused at
    let last = Later::Complete {
        assoc_step: 0,
        terminal: true,
        excluded: false,
        rooted: false,
    };
    let last = one(Entry::DepositComplete, last);
    assert!(matches!(
        priced(&last, &at(tight)),
        Availability::Available(_)
    ));
    let k = one(Entry::Ragequit { hidden: true }, COMPLETE);
    assert_eq!(
        ragequit(&priced(&k, &at(total(&k) - 1)))
            .unwrap_err()
            .code(),
        "AnonExitUnfit"
    );
    assert!(ragequit(&priced(&k, &at(total(&k)))).is_ok());
}

/// Q7: a populated delivery over the cap refuses a deposit for another owner alone; the block rule has its own name.
#[test]
fn step1_rows_of_the_payee_deposit() {
    let row = |bytes| Tx {
        bytes,
        regular: 0,
        state: 0,
        slots: 0,
    };
    let ok = Availability::Available(vec![]);
    for (empty, populated, under, over) in [
        (260_772, 262_628, 72_808, 45_976),
        (261_636, 263_492, 17_512, 101_272),
    ] {
        assert_eq!(CAP - row(empty).sides(&CHAIN, (0, 0)).0, under);
        assert_eq!(row(populated).sides(&CHAIN, (0, 0)).0 - CAP, over);
        assert!(deposit(&row(empty), false, &ok, &CHAIN).is_ok());
        let e = deposit(&row(populated), true, &ok, &CHAIN).unwrap_err();
        assert_eq!(e.code(), "AnonPayeeDepositUnfit");
    }
    let small = Chain {
        block: 1_000_000,
        ..CHAIN
    };
    let e = deposit(&row(100_000), true, &ok, &small).unwrap_err();
    assert_eq!(
        e.code(),
        "AnonBlockTooSmall",
        "block_rule_refuses_AnonBlockTooSmall"
    );
}

/// PQP-0098's pin: paths to members below the threshold reach no verdict, one member more does; a member that is not counted adds nothing.
#[test]
fn paths_below_the_threshold_reach_no_verdict() {
    let v = msig(3, &[(1, MLDSA65), (1, MLDSA65), (2, EOA)]);
    let mut r = reach_of(&v);
    assert!(v.reached(&r, &ASKED));
    r[2].path = false;
    assert!(!v.reached(&r, &ASKED), "2 of 3");
    (r[1].path, r[2].path) = (false, true);
    assert!(v.reached(&r, &ASKED), "1 and 2");
    r[2].valid_max_secs = 240;
    assert!(!v.reached(&r, &ASKED), "a member it cannot ask");
}

/// PQP-0098: lists the chain takes no verdict of have one name whatever the operation; an operation over by itself keeps its own.
#[test]
fn a_verdict_over_the_cap_is_no_fitting_path() {
    let v = flat(3, MLDSA65);
    let of = |regular, verify| {
        let k = [Continuation {
            entry: Entry::StepB,
            tx: Tx {
                regular,
                ..step2(N2304)
            },
            verdict: true,
        }];
        continuations(&k, Some(&v), &reach_of(&v), &ASKED, &CHAIN, |_| {
            Some(verify)
        })
    };
    let names = |a: &Availability| {
        let code = |r: Result<(), SdkError>| r.err().map_or("ok", |e| e.code());
        [code(listed(a)), code(withdraw(a)), code(ragequit(a))]
    };
    assert_eq!(names(&of(1_000_000, 0)), ["ok"; 3]);
    let over = of(1_000_000, 6_000_000);
    assert_eq!(names(&over), ["NoFittingPath"; 3]);
    assert!(matches!(
        over,
        Availability::Unavailable {
            why: Some(Unfit::Over { quorum: 1.. }),
            ..
        }
    ));
    assert_eq!(
        names(&of(CAP, 0)),
        ["ok", "AnonContinuationUnfit", "AnonExitUnfit"]
    );
}

#[test]
fn availability_equals_the_deposit_decision() {
    let step1 = Tx {
        bytes: 1_000,
        regular: 0,
        state: 0,
        slots: 0,
    };
    for (n, ok) in [(7, true), (8, false)] {
        let v = flat(n, MLDSA65);
        let k = [Continuation {
            entry: Entry::DepositComplete,
            tx: step2(N2560),
            verdict: true,
        }];
        let a = continuations(&k, Some(&v), &reach_of(&v), &ASKED, &CHAIN, |_| Some(0));
        assert_eq!(matches!(a, Availability::Available(_)), ok);
        assert_eq!(deposit(&step1, false, &a, &CHAIN).is_ok(), ok);
        if !ok {
            let why = Some(Unfit::Over { quorum: 7 });
            assert_eq!(
                a,
                Availability::Unavailable {
                    entry: "mtxPoolDepositComplete",
                    why
                }
            );
        }
    }
}

/// The bound is the relation's own at the entry's flags, the set's and the matrix's, never another relation's.
#[test]
#[cfg(feature = "pqz-set-n2304-kmax4096")]
fn longest_proof_by_relation_and_flags() {
    let m = |association, creator, link, audited, poseidon2| Modes {
        association,
        creator,
        link,
        audited,
        poseidon2,
        ..Modes::default()
    };
    let d = Some(false);
    let all = m(true, true, true, true, true);
    assert_eq!(
        max_proof(Entry::DepositComplete, &Modes::default()),
        Some(N2304)
    );
    assert_eq!(max_proof(Entry::DepositComplete, &all), Some(208_408));
    assert_eq!(max_proof(Entry::StepA { delivery: d }, &all), Some(222_088));
    let merged = Entry::WithdrawHidden { delivery: d };
    assert_eq!(max_proof(merged, &Modes::default()), Some(230_008));
    assert_eq!(
        max_proof(merged, &m(false, false, false, true, false)),
        Some(230_728)
    );
    for e in [Entry::StepB, Entry::Link, Entry::Withdraw { delivery: d }] {
        assert!(max_proof(e, &all).is_some());
    }
    for hidden in [true, false] {
        assert!(max_proof(Entry::Ragequit { hidden }, &all).is_some());
    }
    assert_eq!(max_proof(Entry::PostAspRoot, &all), None);
}

fn with_len(s: &Signer, sig: usize, e: Encoding) -> usize {
    result_len(Some(s.index), sig, 0, &ASKED, e)
}

/// The boundary rows of §10's table: a part and a single key's verdict, in JSON and in ABI.
#[test]
fn result_sizes_at_the_64_kib_bound() {
    let s = &flat(1, WEBAUTHN).signers()[0].clone();
    let part = |sig, e| with_len(s, sig, e);
    let verdict = |sig, e| result_len(None, sig, 96, &ASKED, e);
    use Encoding::{Abi, Json};
    assert_eq!((part(0, Json), verdict(0, Json)), (643, 858));
    for (sig, row) in [
        (32_320, [65_283, 65_498, 33_344, 33_440]),
        (32_352, [65_347, 65_562, 33_376, 33_472]),
        (32_416, [65_475, 65_690, 33_440, 33_536]),
        (32_448, [65_539, 65_754, 33_472, 33_568]),
    ] {
        let got = [
            part(sig, Json),
            verdict(sig, Json),
            part(sig, Abi),
            verdict(sig, Abi),
        ];
        assert_eq!(got, row, "{sig}");
    }
    assert_eq!(
        (part(64_512, Abi), verdict(64_416, Abi)),
        (RESULT_MAX, RESULT_MAX)
    );
    assert_eq!(verdict(64_448, Abi), 65_568);
    // a WebAuthn signer is asked in ABI, a lattice one in JSON
    let v = msig(1, &[(1, WEBAUTHN), (1, MLDSA65)]);
    let at = |i: usize| counted(&v.signers()[i], true, &reach_of(&v), &ASKED);
    assert_eq!((at(0), at(1)), (Some(Abi), Some(Json)));
    assert_eq!(
        counted(&v.signers()[0], false, &reach_of(&v), &ASKED),
        Some(Abi)
    );
}

#[test]
fn webauthn_member_alone_admitted_at_n2048() {
    let alone = flat(1, WEBAUTHN);
    assert_eq!(worst(&alone, N2048).floor, 16_581_528);
    assert!(try_admit(&alone, &step2(N2048), &CHAIN).is_ok());
    assert_eq!(
        try_admit(&alone, &step2(N2304), &CHAIN),
        Err(Unfit::NoPath),
        "17,406,872"
    );
    // a quorum without it: the member is left out, not asked
    let rest = msig(2, &[(1, WEBAUTHN), (1, MLDSA65), (1, MLDSA65)]);
    for proof in [N2048, N2304] {
        let a = try_admit(&rest, &step2(proof), &CHAIN).unwrap();
        assert_eq!(a.signers, [(1, Encoding::Json), (2, Encoding::Json)]);
        assert_eq!(a.worst.lists, 1);
    }
    // threshold 2 without a second `mldsa65`: 16,806,808 is over and nothing is left
    let two = msig(2, &[(1, WEBAUTHN), (1, MLDSA65)]);
    assert_eq!(worst(&two, N2048).floor, 16_806_808);
    assert_eq!(try_admit(&two, &step2(N2048), &CHAIN), Err(Unfit::NoPath));
}

#[test]
fn signer_without_a_path_not_counted() {
    let v = msig(2, &[(1, MLDSA65), (1, MLDSA65), (1, MLDSA65)]);
    let mut r = reach_of(&v);
    let at = |r: &[Reach]| admit(&v, r, &ASKED, &step2(N2304), &CHAIN, |_| Some(0));
    r[0].path = false;
    assert_eq!(at(&r).unwrap().signers.len(), 2);
    // below the threshold: no path; the signer not in the configuration at all is the same
    r.remove(1);
    assert_eq!(
        at(&r),
        Err(Unfit::NoPath),
        "paths_below_threshold_no_fitting_path"
    );
    let single = Verifier::Single(Signer {
        index: 0,
        ua: ua(0),
        kind: MLDSA65,
        weight: 1,
    });
    assert!(admit(
        &single,
        &reach_of(&single),
        &ASKED,
        &step2(N2304),
        &CHAIN,
        |_| Some(0)
    )
    .is_ok());
    assert_eq!(
        admit(&single, &[], &ASKED, &step2(N2304), &CHAIN, |_| Some(0)),
        Err(Unfit::NoPath)
    );
}

/// A leaf signature of the request over a signer's `sig_max` leaves it out; at a configured 8,192 B it counts.
#[test]
fn depositor_assertion_1024_counted_8192_not_at_the_floor_counted_at_sig_max_8192() {
    let v = flat(1, MLDSA65);
    let mut r = reach_of(&v);
    let at =
        |r: &[Reach], auth: &[usize]| counted(&v.signers()[0], true, r, &Asked { auth, ..ASKED });
    assert!(at(&r, &[1_024]).is_some());
    assert!(at(&r, &[1_024, 8_192]).is_none());
    r[0].sig_max = 8_192;
    assert!(at(&r, &[1_024, 8_192]).is_some());
    assert!(
        at(&r, &[usize::MAX]).is_none(),
        "a member whose signature the wallet cannot bound"
    );
}

/// PQP-0098 (d): the caps leave a time to ask at at every second of a minute.
#[test]
fn signer_capped_at_240_not_counted() {
    let v = flat(1, MLDSA65);
    let at = |request_max_secs, valid_max_secs| {
        let r = [Reach {
            request_max_secs,
            valid_max_secs,
            ..reach_of(&v)[0].clone()
        }];
        counted(&v.signers()[0], true, &r, &ASKED).is_some()
    };
    for (request, valid, ok) in [
        (600, 120, false),
        (600, 240, false),
        (600, 299, false),
        (600, 300, true),
        (30, 3_600, false),
        (60, 3_600, false),
        (120, 3_600, true),
    ] {
        assert_eq!(at(request, valid), ok, "{request} {valid}");
    }
}

/// The figures come from the chain's rows: the reference table's, and none without the standard side's row.
#[test]
fn chain_figures_are_the_tables() {
    let mut t = crate::GasTable::parse(gas::reference_file()).unwrap();
    let of = |t: &crate::GasTable| {
        let t = Tables {
            rows: &t.rows,
            opt_in: &[],
            tables: &[],
            registry: None,
            precompiled: &[MLDSA65],
        };
        let c = Chain::of(&t, Some(CAP), 60_000_000);
        // a member's check without its calldata, which its bytes price
        let of = |bytes| t.signature(MLDSA65, bytes).unwrap().0;
        let check = of(true) - of(false);
        c.map(|c| {
            (
                c.intrinsic,
                c.floor_byte,
                c.standard_byte,
                c.slot,
                check % 64,
            )
        })
    };
    assert_eq!(of(&t), Some((21_000, 64, 16, 97_920, 0)));
    t.rows.base.retain(|b| b.entry != gas::TX_STANDARD);
    assert_eq!(of(&t), None);
}
