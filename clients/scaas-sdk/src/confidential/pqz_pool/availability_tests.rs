// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 32: the ragequit's fit per depositor kind, against the rows of L2's run on a real chain. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
use super::super::world::{fake_chain, low, World, TOKEN};
use super::*;
use crate::op::gas::{reference_file, with_margin, with_tx};
use crate::GasTable;
use std::collections::BTreeMap;
use std::sync::Arc;

/// The record of L2's Task 30 (owner 2026-12-13): each (kind, shape) sent to a local chain and its answer.
const RECORD: &str =
    include_str!("../../../../../smartcontracts/evm/runs/2026-12-13-pqz-pool-l2-ragequit-fit.txt");

/// Every row of the record on a chain without the kinds' precompiles: priced at the record's own bound of the key's check and
/// the shape's measured row, a row the chain refused at the cap is refused here, a row with room is not. A row the record
/// calls unfit by its bound and the chain took is the figure's to decide. A shape without a measured row is refused by name.
#[tokio::test(flavor = "multi_thread")]
async fn unfit_exit_refused_for_every_row_of_the_record() {
    let w = World::owner(false).await;
    let (chain_profile, ..) = evm(&w.sdk, "local").unwrap();
    let kinds = BTreeMap::from([
        ("mldsa44", 0x0130),
        ("mldsa65", 0x0131),
        ("fndsa512", 0x0132),
        ("mldsa87", 0x0134),
        ("fndsa1024", 0x0135),
    ]);
    let mut seen = BTreeMap::<_, usize>::new();
    for line in RECORD.lines() {
        let f: Vec<&str> = line.split(" | ").collect();
        let ["soft", "n2304-kmax4096", name, shape, payout, expected, answer, _, _, _, _, _, bound, ..] =
            f[..]
        else {
            continue;
        };
        // a quorum signs no pool authorization of its own here: its members' lengths are no single key's
        let Some(kind) = kinds.get(name) else {
            continue;
        };
        let (flags, matrix) = shape.split_once(' ').unwrap().1.split_once(' ').unwrap();
        let modes = Modes {
            creator: flags.contains("C1"),
            audited: flags.contains("U1"),
            poseidon2: matrix == "p2",
            ..Modes::default()
        };
        let mut c = chain_profile.clone();
        c.gas = with_tx(GasTable::parse_own(reference_file()).unwrap().rows);
        c.gas.verify.retain(|v| v.signer == *kind);
        c.gas.verify.truncate(1);
        for v in &mut c.gas.verify {
            (v.gas, v.margin, v.line) = (
                bound.replace(',', "").parse().unwrap(),
                0,
                Default::default(),
            );
        }
        let fit = Fit {
            side: None,
            modes,
            known: Known {
                rooted: true,
                ..Known::default()
            },
            limit: 1 << 27,
            anyone: false,
            precompiled: vec![],
        };
        let hidden = payout == "hidden";
        let by = By {
            key: None,
            ua: [0; 32],
            kind: *kind,
            slots: vec![],
        };
        let got = fit.exit(
            (&w.sdk, &c),
            None,
            w.sdk.now(),
            &modes,
            (hidden, &by, false),
        );
        let got = match got {
            Ok(a) => super::super::price::ragequit(&a).map_or_else(|e| e.code(), |()| "fits"),
            Err(e) => e.code(),
        };
        let what = format!("{name} {shape} {payout}: {expected}, {answer}: {got}");
        *seen.entry((hidden, got)).or_default() += 1;
        match (expected, answer) {
            _ if got == "GasUnquoted" => {}
            ("unfit", a) if a.starts_with("REFUSED_CAP") => {
                assert_eq!(got, "AnonExitUnfit", "{what}")
            }
            ("unfit", "LANDED_WITHIN_BOUND") => {}
            _ => assert_eq!(got, "fits", "{what}"),
        }
    }
    println!("{seen:?}");
    // three of the eight hidden shapes and two of the four public ones have a measured row
    let n = |hidden, got| seen.get(&(hidden, got)).copied().unwrap_or(0);
    assert_eq!((n(true, "GasUnquoted"), n(false, "GasUnquoted")), (25, 10));
    assert!(n(true, "AnonExitUnfit") >= 4, "{seen:?}");
    assert!(n(true, "fits") >= 4, "{seen:?}");
    assert_eq!(n(false, "fits"), 10);
}

#[cfg(feature = "pqz-set-n2304-kmax4096")]
const MLDSA65: u16 = 0x0131;

/// Signers of `kinds`, one a slot, each of weight 1; the client `w` has a path to them all.
#[cfg(feature = "pqz-set-n2304-kmax4096")]
fn reached(w: &World, kinds: &[u16]) -> Vec<super::super::price::Signer> {
    use super::super::ask::Lean;
    use super::super::price::Signer;
    use super::super::verifier::{Direct, Paths};
    let slot = |(index, kind): (u16, &u16)| Signer {
        index,
        ua: [index as u8 + 1; 32],
        kind: *kind,
        weight: 1,
    };
    let slots: Vec<Signer> = (0..).zip(kinds).map(slot).collect();
    let e = scaas_rpc::Endpoint::new("http://127.0.0.1:9", scaas_rpc::Class::Named, None, None);
    let list = scaas_rpc::NodeList::new(
        vec![e.unwrap()],
        scaas_rpc::Policy::Failover,
        5_000,
        5_000,
        10_000,
    );
    let client = Direct {
        names: vec!["v".into()],
        client: scaas_rpc::verify::VerifyClient::new(list.unwrap()).unwrap(),
    };
    let paths = Paths {
        endpoints: slots.iter().map(|s| (s.ua, client.clone())).collect(),
        ..Paths::default()
    };
    let lean = Lean {
        paths,
        ..Lean::default()
    };
    let mut lock = w.sdk.lean.lock().unwrap();
    lock.insert("local".into(), Arc::new(lean));
    slots
}

/// What is read of an `OFFCHAIN` token whose verdicts are `verifier`'s, on a chain with the precompile of its ML-DSA kind.
#[cfg(feature = "pqz-set-n2304-kmax4096")]
fn offchain(verifier: super::super::price::Verifier, limit: u64) -> Fit {
    Fit {
        side: Some(Side {
            ua: [9; 32],
            epoch: 7,
            psid: [0x9c; 32],
            pool_psid: [0x1a; 32],
            tax_psid: None,
            pool_tax_psid: None,
            verifier,
            recs: crate::records::Recs::of_list(vec![]),
        }),
        modes: Modes {
            offchain: true,
            ..Modes::default()
        },
        known: Known {
            rooted: true,
            ..Known::default()
        },
        limit,
        anyone: false,
        precompiled: vec![MLDSA65],
    }
}

/// A chain profile without any gas row, on a token of either mode: what `prepare` holds back, whoever carries it, and what goes on to
/// its quote, where a gateway asks no figure. Held back is a transaction that owes another one nobody can price, and a hidden exit.
#[tokio::test(flavor = "multi_thread")]
#[cfg(feature = "pqz-set-n2304-kmax4096")]
async fn without_a_gas_row_only_what_owes_another_is_held_back() {
    use super::super::ops::Tx as Of;
    use super::super::price::Verifier;
    use super::super::relay::Fees;
    let w = World::owner(false).await;
    let (c, ..) = evm(&w.sdk, "local").unwrap();
    assert!(c.gas.base.is_empty() && c.gas.verify.is_empty() && c.gas_opt_in.is_empty());
    let one = (w.sdk.as_ref(), &c);
    let code = |r: Result<(), SdkError>| r.err().map_or("ok", |e| e.code());
    let d = Some(false);
    let checked = offchain(Verifier::Single(reached(&w, &[MLDSA65]).remove(0)), 1 << 27);
    assert_eq!(checked.check(one).unwrap(), Check::Unquoted);
    let plain = Fit {
        side: None,
        modes: Modes::default(),
        known: Known::default(),
        limit: 1 << 27,
        anyone: false,
        precompiled: vec![],
    };
    for f in [checked, plain] {
        let (m, at) = (f.modes, f.modes.offchain);
        for e in [
            Entry::Withdraw { delivery: d },
            Entry::WithdrawHidden { delivery: d },
            Entry::StepA { delivery: d },
            Entry::StepB,
            Entry::Link,
            Entry::DepositComplete,
        ] {
            assert_eq!(code(f.takes(one, &m, e, 0)), "ok", "{} {at}", e.name());
        }
        assert_eq!(code(f.exits(one, &m, false, None)), "ok", "{at}");
        // a hidden exit; a hidden deposit, for its step 2; a first spend, for the step B or the link it owes
        assert_eq!(code(f.exits(one, &m, true, None)), "GasUnquoted", "{at}");
        let lean = w.sdk.lean("local");
        let two = f.step_two(one.0, one.1, lean.as_deref(), &[], w.sdk.now());
        assert_eq!(code(two.map(|_| ())), "GasUnquoted", "{at}");
        for owed in [Of::StepB, Of::Link] {
            let all = (&[owed][..], &Fees::default());
            let r = f.owed(one, lean.as_deref(), w.sdk.now(), &m, all);
            assert_eq!(code(r.map(|_| ())), "GasUnquoted", "{at}");
        }
    }
}

/// What a verdict adds to a taxed payment is what the registry's check of it costs: a single key's row, an `msig`'s own with its reached
/// members', the dearest list; an EOA is the native reference in either.
#[tokio::test(flavor = "multi_thread")]
#[cfg(feature = "pqz-set-n2304-kmax4096")]
async fn a_verdict_is_priced_as_the_registry_checks_it() {
    use super::super::price::Verifier;
    let w = World::owner(false).await;
    let (mut c, ..) = evm(&w.sdk, "local").unwrap();
    c.gas = with_tx(GasTable::parse_own(reference_file()).unwrap().rows);
    let of = |v: Verifier| offchain(v, 1 << 27).verdict((&w.sdk, &c));
    let msig = |kinds: &[u16], threshold| Verifier::Msig {
        version: 0,
        threshold,
        slots: reached(&w, kinds),
    };
    let one = |kind| Verifier::Single(reached(&w, &[kind]).remove(0));
    // the reference table's rows: 174,000 a check; the `msig` 15,000 and 11,443 a member, and the memory of its bytes
    let memory = |bytes: u64| bytes * bytes / 32_768;
    assert_eq!(of(one(0)).unwrap(), (0, 96), "an EOA");
    assert_eq!(of(one(MLDSA65)).unwrap(), (174_000, 3_328));
    let soft = Fit {
        precompiled: vec![],
        ..offchain(one(MLDSA65), 1 << 27)
    };
    let soft = soft.verdict((&w.sdk, &c)).unwrap();
    assert_eq!(soft, (5_832_000, 3_328), "no precompile: its cached key");
    let eoa = 15_000 + 11_443 + memory(288);
    assert_eq!(of(msig(&[1], 1)).unwrap(), (eoa, 288), "1 of 1 EOA");
    let two = 15_000 + 2 * (11_443 + 174_000) + memory(7_040);
    let v = msig(&[1, MLDSA65, MLDSA65], 2);
    assert_eq!(of(v).unwrap(), (two, 7_040), "the dearest two of three");
    // a member without a path is in no list; below the threshold there is none
    let mut v = msig(&[1, MLDSA65], 1);
    reached(&w, &[1]);
    assert_eq!(of(v.clone()).unwrap(), (eoa, 288), "the EOA alone");
    if let Verifier::Msig { threshold, .. } = &mut v {
        *threshold = 2;
    }
    let code = |r: Result<_, SdkError>| r.err().map_or("ok", |e| e.code());
    assert_eq!(code(of(v)), "NoFittingPath");
    let mut bare = c.clone();
    bare.gas.verify.retain(|v| v.signer != MLDSA65);
    let f = offchain(one(MLDSA65), 1 << 27);
    assert_eq!(code(f.verdict((&w.sdk, &bare))), "GasUnquoted");
    let none = Fit { side: None, ..f };
    assert_eq!(none.verdict((&w.sdk, &c)).unwrap(), (0, 0), "no verifier");

    // the look ahead of a payout, by the same lists: a cap that the members' checks alone would pass
    let modes = Modes {
        offchain: true,
        ..Modes::default()
    };
    let row = c.gas.base.iter().find(|b| b.entry == Entry::StepB.name());
    let mut row = row.unwrap().clone();
    // its execution binds, not the floor of its calldata
    (row.gas, row.regular) = (30_000_000, Some(13_000_000));
    row.variant = Some(Entry::StepB.variant(&modes));
    c.gas.base.retain(|b| b.entry != row.entry);
    c.gas.base.push(row);
    c.tx_gas_cap = Some(1 << 40);
    let at = |c: &ChainProfile, v: &Verifier| {
        let r = offchain(v.clone(), 1 << 40).cost((&w.sdk, c), &modes, (Entry::StepB, 0));
        r.unwrap().0
    };
    // beside an EOA alone: the group's own check, and the words of a member in its list
    let (alone, group) = (one(0), msig(&[1], 1));
    let words = 16 * (288 - 96);
    assert_eq!(at(&c, &group) - at(&c, &alone), eoa + words);
    let least = at(&c, &group);
    for (cap, want) in [(least, "ok"), (least - 1, "NoFittingPath")] {
        c.tx_gas_cap = Some(cap);
        let r = offchain(group.clone(), 1 << 40).takes((&w.sdk, &c), &modes, Entry::StepB, 0);
        assert_eq!(code(r.map(|_| (0, 0))), want, "a cap of {cap}");
    }
}

/// PQP-0098: every transaction of the pool that carries a verdict, at its longest proof and the dearest list of the signers with a path:
/// a list the chain does not take is `NoFittingPath`, and the same one with a cheaper check goes on.
#[tokio::test(flavor = "multi_thread")]
#[cfg(feature = "pqz-set-n2304-kmax4096")]
async fn a_list_the_chain_refuses_is_named_for_every_entry() {
    use super::super::price::Verifier;
    let w = World::owner(false).await;
    let (chain_profile, ..) = evm(&w.sdk, "local").unwrap();
    let slots = reached(&w, &[MLDSA65; 3]);
    let modes = Modes {
        offchain: true,
        ..Modes::default()
    };
    let fit = |limit| {
        let v = Verifier::Msig {
            version: 0,
            threshold: 2,
            slots: slots.clone(),
        };
        offchain(v, limit)
    };
    let priced = |check: u64| {
        let mut c = chain_profile.clone();
        c.gas = with_tx(GasTable::parse_own(reference_file()).unwrap().rows);
        c.gas.verify.retain(|v| [MLDSA65, MSIG].contains(&v.signer));
        for v in c.gas.verify.iter_mut().filter(|v| v.signer == MLDSA65) {
            (v.gas, v.margin, v.line) = (check, 0, Default::default());
        }
        c
    };
    let d = |on| Some(on);
    for e in [
        Entry::Withdraw { delivery: d(true) },
        Entry::Withdraw { delivery: d(false) },
        Entry::WithdrawHidden { delivery: d(true) },
        Entry::StepA { delivery: d(true) },
        Entry::StepB,
        Entry::Link,
        Entry::DepositComplete,
    ] {
        let of = |check, limit| {
            let mut c = priced(check);
            // the entry's cheapest measured shape stands for this one, which has no row of its own
            let rows = c.gas.base.iter();
            let rows = rows.filter(|b| b.entry == e.name() && b.kind == "pqz");
            let mut row = rows.min_by_key(|b| b.gas).unwrap().clone();
            row.variant = Some(e.variant(&modes));
            c.gas.base.retain(|b| b.kind != "pqz");
            c.gas.base.push(row);
            let r = fit(limit).takes((&w.sdk, &c), &modes, e, 0);
            r.err().map_or("ok", |e| e.code())
        };
        assert_eq!(of(100_000, 1 << 27), "ok", "{e:?}");
        assert_eq!(of(8_000_000, 1 << 27), "NoFittingPath", "{e:?}");
        // over by itself: not the verifier's, the name its quote gives
        assert_eq!(of(8_000_000, 1_000_000), "GasAboveTxCap", "{e:?}");
        let mut c = priced(100_000);
        c.gas.base.retain(|b| b.kind != "pqz");
        assert!(
            fit(1 << 27).takes((&w.sdk, &c), &modes, e, 0).is_ok(),
            "{e:?}: no row"
        );
    }
}

/// Contract spec §10, "Admission counts what the known state allows": what a later entry finds written, by the token's own words at one
/// block; and a read that no node answers leaves no step 2 to count on.
#[tokio::test(flavor = "multi_thread")]
async fn the_known_state_is_the_tokens_own() {
    let mut w = World::payee(false).await;
    w.node.s.lock().unwrap().step = 2;
    let token = TOKEN.into_array();
    let read = async |w: &World| Fit::read(&w.sdk, "local", token, None).await;
    let of = |rooted, listed, last| Known {
        rooted,
        listed,
        last,
    };
    w.sim.sunk(70, false, (1, 1));
    w.land();
    let known = read(&w).await.unwrap().known;
    assert_eq!(known, of(false, false, false), "the creation's root alone");
    let n = w.sim.sunk(70, false, (1, 2));
    w.sim.completed(&n);
    w.land();
    let known = read(&w).await.unwrap().known;
    assert_eq!(known, of(true, false, false), "after a completion");
    w.node.s.lock().unwrap().completions.clear();
    w.node.s.lock().unwrap().epoch = 1;
    let known = read(&w).await.unwrap().known;
    assert_eq!(known, of(true, false, false), "after an exclusion");
    w.audited([0xa0; 32], None);
    assert!(!read(&w).await.unwrap().known.listed, "an auditor, no list");
    let slot = (
        low(TOKEN),
        crate::text::hex(&crate::confidential::pqz::ns("disclosureMode")),
    );
    {
        let mut c = w.node.c.lock().unwrap();
        let mut word = crate::text::unhex(&c.storage[&slot]).unwrap();
        word[1] = 1;
        c.storage.insert(slot, crate::text::hex(&word));
    }
    assert!(read(&w).await.unwrap().known.listed, "bit 32");

    let c = w.sdk.confidential();
    w.node.s.lock().unwrap().left = Some(0);
    let e = c.pqz_anon_availability("local".into(), low(TOKEN)).await;
    assert_eq!(e.err().map(|e| e.code()), Some("AnonDepositUnavailable"));
}

/// The least block gas limit a step B and a step 2 are admitted at: a word for the auditor's copy on a token with an auditor list alone,
/// 64 of the association path where its root is written, no frontier word at the last reservation.
#[tokio::test(flavor = "multi_thread")]
#[cfg(feature = "pqz-set-n2304-kmax4096")]
async fn a_word_that_no_landing_creates_refuses_nothing() {
    use super::super::ops::Tx as Of;
    use super::super::relay::Fees;
    const WORD: u64 = 97_920;
    let w = World::owner(false).await;
    let (chain_profile, ..) = evm(&w.sdk, "local").unwrap();
    let mut c = chain_profile.clone();
    c.gas = with_tx(GasTable::parse_own(reference_file()).unwrap().rows);
    // one measured figure of each entry, whatever the token: what differs is the slots alone
    let shape = |audited, assoc_step| Modes {
        audited,
        assoc_step,
        ..Modes::default()
    };
    for (e, of) in [
        (Entry::StepB, [shape(false, 0), shape(true, 0)].to_vec()),
        (Entry::DepositComplete, vec![shape(false, 2)]),
    ] {
        let row = c.gas.base.iter().find(|b| b.entry == e.name());
        let row = row.unwrap().clone();
        c.gas.base.retain(|b| b.entry != e.name());
        for m in of {
            let mut b = row.clone();
            b.variant = Some(e.variant(&m));
            c.gas.base.push(b);
        }
    }
    c.tx_gas_cap = Some(1 << 40);
    let fit = |limit, known| Fit {
        side: None,
        modes: Modes::default(),
        known,
        limit,
        anyone: false,
        precompiled: vec![],
    };
    let least = |admits: &dyn Fn(u64) -> bool| {
        let (mut no, mut yes) = (0u64, 1 << 40);
        assert!(admits(yes));
        while yes - no > 1 {
            let mid = no + (yes - no) / 2;
            match admits(mid) {
                true => yes = mid,
                false => no = mid,
            }
        }
        yes
    };
    let at = (&*w.sdk, &c);
    let step_b = |listed, audited| {
        let known = Known {
            listed,
            ..Known::default()
        };
        let modes = Modes {
            audited,
            ..Modes::default()
        };
        let fees = Fees {
            fee_b: Some(1),
            ..Fees::default()
        };
        least(&|limit| {
            let a = fit(limit, known).owed(at, None, 0, &modes, (&[Of::StepB], &fees));
            matches!(a.unwrap(), Availability::Available(_))
        })
    };
    assert_eq!(step_b(true, true) - step_b(false, true), WORD);
    assert_eq!(step_b(true, false), step_b(false, false), "no auditor");
    let step_two = |known: Known| {
        least(&|limit| {
            let mut f = fit(limit, known);
            f.modes.assoc_step = 2;
            let a = f.step_two(at.0, at.1, None, &[], 0).unwrap();
            matches!(a, Availability::Available(_))
        })
    };
    let first = step_two(Known::default());
    let rooted = Known {
        rooted: true,
        ..Known::default()
    };
    let last = Known {
        last: true,
        ..Known::default()
    };
    assert_eq!(first - step_two(rooted), 2 * WORD);
    assert_eq!(first - step_two(last), 2 * WORD);
}

/// A payer is a path where its own quote of the step 2 would pass: on a chain whose L1 part is gas that part is beside the figure under
/// the block's limit, at the edge as in the quote.
#[tokio::test(flavor = "multi_thread")]
async fn a_payers_l1_gas_is_in_its_step_two() {
    use super::super::world::{sdk_edited, words_in, OWNER};
    const L1: u64 = 3_000_000;
    let w = World::owner(false).await;
    let call = "0x00000000000000000000000000000000000000c8";
    let words = format!("0x{L1:064x}{:064x}{:064x}", 1, 1);
    let answer = (call.into(), "0x77d488a2".into(), words);
    w.node.c.lock().unwrap().answers.push(answer);
    for (model, l1) in [(None, 0), (Some(crate::L1Fee::InEstimate), L1)] {
        w.node.c.lock().unwrap().block_gas_limit = 200_000_000;
        let gas = with_tx(GasTable::parse_own(reference_file()).unwrap().rows);
        let (mem, urls) = (crate::vault::MemoryStore::new(), [&w.node.url[..]]);
        let named = [scaas_rpc::Class::Named];
        let sdk = sdk_edited(
            mem,
            (&urls, &named),
            scaas_rpc::Policy::Failover,
            gas,
            vec![],
            |p| (p.tx_gas_cap, p.l1_fee) = (None, model),
        )
        .await;
        let key = crate::op::KeyRef::Native {
            seed: words_in(&sdk, OWNER).await,
            network: "evm".into(),
            index: 0,
        };
        let f = Fit::read(&sdk, "local", TOKEN.into_array(), None).await;
        let f = f.unwrap();
        let (c, ..) = evm(&sdk, "local").unwrap();
        let later = f.step_two(&sdk, &c, None, &[], sdk.now()).unwrap();
        let (_, whole, _) = f.step_two_figure(&sdk, &c, &later).unwrap();
        for (block, want) in [(whole + l1, "ok"), (whole + l1 - 1, "GasAboveTxCap")] {
            w.node.c.lock().unwrap().block_gas_limit = block;
            let at = (&f, &later);
            let got = super::super::hidden::payer(&sdk, &c, "local", &key, TOKEN.into_array(), at);
            let got = got.await.err().map_or("ok", |e| e.code());
            assert_eq!(got, want, "an L1 part of {l1} gas on a block of {block}");
        }
    }
}

/// docs/clients/scaas-sdk.md#linea-local-quote: on a `Linea` chain the payer's check of a step 2 holds the cost with the raise to the
/// caps: refused one wei under it, a path at it. The control: with no raise the lower cap is no bar.
#[tokio::test(flavor = "multi_thread")]
async fn a_payers_linea_raise_is_in_its_step_two() {
    use super::super::world::{sdk_limited, words_in, OWNER};
    let w = World::owner(false).await;
    w.node.c.lock().unwrap().block_gas_limit = 200_000_000;
    w.node.c.lock().unwrap().extra_data = fake_chain::linea_header();
    let linea = Some(crate::L1Fee::Linea);
    // the cost of the step 2 as its own quote has it, read from the first run
    let mut cost = 0u128;
    for (model, under, want) in [
        (linea, None, "ok"),
        (linea, Some(1), "FeeAboveCap"),
        (linea, Some(0), "ok"),
        (None, Some(1), "ok"),
    ] {
        let gas = with_tx(GasTable::parse(reference_file()).unwrap().rows);
        let (mem, urls) = (crate::vault::MemoryStore::new(), [&w.node.url[..]]);
        let named = [scaas_rpc::Class::Named];
        let sdk = sdk_limited(
            mem,
            (&urls, &named),
            scaas_rpc::Policy::Failover,
            gas,
            vec![],
            |p, l| {
                (p.tx_gas_cap, p.l1_fee) = (None, model);
                if let Some(under) = under {
                    l.max_cost = (cost - under).to_string();
                }
            },
        )
        .await;
        let key = crate::op::KeyRef::Native {
            seed: words_in(&sdk, OWNER).await,
            network: "evm".into(),
            index: 0,
        };
        let f = Fit::read(&sdk, "local", TOKEN.into_array(), None).await;
        let f = f.unwrap();
        let (c, _, pool) = evm(&sdk, "local").unwrap();
        let later = f.step_two(&sdk, &c, None, &[], sdk.now()).unwrap();
        let (_, whole, n) = f.step_two_figure(&sdk, &c, &later).unwrap();
        if under.is_none() {
            let own = pool.fees(scaas_rpc::Purpose::Plain).await.unwrap();
            let more = fake_chain::linea_priority(n, whole) - own.max_priority_fee_per_gas;
            cost = u128::from(with_margin(whole)) * (own.max_fee_per_gas + more);
        }
        let at = (&f, &later);
        let got = super::super::hidden::payer(&sdk, &c, "local", &key, TOKEN.into_array(), at);
        let got = got.await.err().map_or("ok", |e| e.code());
        assert_eq!(got, want, "{model:?}, {under:?} under {cost}");
    }
}

/// CLI-SDK-0042, ARCH-POS-0018: under a cap of 2^24 every measured withdraw and every measured exit is built, each at its longest proof;
/// the one row between the cap and the cap less the margin is among them.
#[tokio::test(flavor = "multi_thread")]
#[cfg(feature = "pqz-set-n2304-kmax4096")]
async fn every_measured_withdraw_and_exit_fits_a_cap_of_two_to_the_24() {
    let w = World::owner(false).await;
    let (mut c, ..) = evm(&w.sdk, "local").unwrap();
    c.gas = with_tx(GasTable::parse_own(reference_file()).unwrap().rows);
    c.tx_gas_cap = Some(1 << 24);
    let d = Some(false);
    let (mut over, mut n) = (vec![], [0; 4]);
    for bits in 0..64u8 {
        let on = |i: u8| bits >> i & 1 == 1;
        let modes = Modes {
            association: on(0),
            creator: on(1),
            link: on(2),
            audited: on(3),
            poseidon2: on(4),
            opening: on(5),
            ..Modes::default()
        };
        let fit = Fit {
            side: None,
            modes,
            known: Known::default(),
            limit: 1 << 27,
            anyone: false,
            precompiled: vec![],
        };
        for (i, e) in [
            Entry::Withdraw { delivery: d },
            Entry::WithdrawHidden { delivery: d },
            Entry::Ragequit { hidden: true },
            Entry::Ragequit { hidden: false },
        ]
        .into_iter()
        .enumerate()
        {
            let variant = e.variant(&modes);
            let is =
                |b: &&crate::GasBase| b.entry == e.name() && b.variant.as_ref() == Some(&variant);
            if !c.gas.base.iter().any(|b| is(&b)) {
                continue;
            }
            n[i] += 1;
            let one = (w.sdk.as_ref(), &c);
            let r = match e {
                Entry::Ragequit { hidden } => fit.exits(one, &modes, hidden, None),
                _ => fit.takes(one, &modes, e, 0),
            };
            if let Err(why) = r {
                over.push(format!("{} {variant}: {}", e.name(), why.code()));
            }
        }
    }
    assert!(n.iter().all(|n| *n > 0), "{n:?}");
    assert_eq!(over, [""; 0]);
}

/// CLI-SDK-0042: an exit whose depositor is not known yet is refused only where no kind of key sends it, whichever kind comes first; it is
/// unquoted where none is known to and one has no row.
#[tokio::test(flavor = "multi_thread")]
async fn an_exit_of_an_unknown_depositor_is_told_over_all_kinds() {
    use super::super::world::every_shape;
    let w = World::owner(false).await;
    let (mut c, ..) = evm(&w.sdk, "local").unwrap();
    c.tx_gas_cap = Some(1 << 24);
    let any = By::any_holder();
    let (first, rest) = any.kinds().split_first().unwrap();
    let modes = Modes::default();
    let mut said = |rowless: &[u16], dear: &[u16]| {
        c.gas = every_shape(dear);
        c.gas.verify.retain(|v| !rowless.contains(&v.signer));
        let fit = Fit {
            side: None,
            modes,
            known: Known::default(),
            limit: 1 << 27,
            anyone: false,
            precompiled: crate::line::PQ_VERIFY.to_vec(),
        };
        let r = fit.exits((w.sdk.as_ref(), &c), &modes, true, None);
        r.err().map_or("ok", |e| e.code())
    };
    let last = &rest[rest.len() - 1..];
    for (rowless, dear, want) in [
        (&[*first][..], &[][..], "ok"),
        (last, &[], "ok"),
        (&[], &any.kinds()[..rest.len()], "ok"),
        (&[*first], rest, "GasUnquoted"),
        (last, &any.kinds()[..rest.len()], "GasUnquoted"),
        (&[], any.kinds(), "GasAboveTxCap"),
    ] {
        assert_eq!(
            said(rowless, dear),
            want,
            "without a row {rowless:x?}, dear {dear:x?}"
        );
    }
}

/// CLI-SDK-0009's Change of 2026-12-29: every debit of an `OFFCHAIN` token is its own path's row and the check of the verdict by the
/// verifier's own kind, an `msig`'s with its slots'; the `PRECOMPILE` row never answers, and a check without a row is no figure. A
/// roll-over asks no verdict: its quote is its one row, whatever the token.
#[tokio::test(flavor = "multi_thread")]
#[cfg(feature = "pqz-set-n2304-kmax4096")]
async fn a_debit_is_its_paths_row_and_its_verifiers_check() {
    use super::super::price::Verifier;
    use crate::op::gas::{self, Calldata, Figure, OFFCHAIN};
    let w = World::owner(false).await;
    let (mut c, ..) = evm(&w.sdk, "local").unwrap();
    c.gas = with_tx(GasTable::parse_own(reference_file()).unwrap().rows);
    const DEBITS: [&str; 6] = [
        "mtxConfidentialTransferSingle",
        "mtxConfidentialTransferSingleCompact",
        "mtxConfidentialTransfer",
        "mtxConfidentialTransferCompact",
        "mtxUnshield",
        "mtxUnshieldUnwrap",
    ];
    let shape =
        json!({"mode": 0, "fee": "0", "amount": "1", "n": "0", "args": {"legs": [null, null]}});
    let figure = |c: &ChainProfile, entry: &str, check| {
        crate::op::quote::figure(
            &w.sdk,
            c,
            (entry, "pqz", MLDSA65, false),
            &json!(null),
            &shape,
            "0",
            None,
            Calldata::Unsigned(1_000),
            None,
            &[],
            &[],
            &[MLDSA65],
            &[],
            None,
            check,
        )
        .unwrap()
    };
    let one = |kind| Verifier::Single(reached(&w, &[kind]).remove(0));
    let check = |c: &ChainProfile, v| offchain(v, 1 << 27).check((&w.sdk, c)).unwrap();
    let eoa = check(&c, one(0));
    assert_eq!(eoa, Check::Of { gas: 0, bytes: 96 });
    let mut one_path = c.clone();
    let off = |b: &crate::GasBase| b.variant.as_deref() == Some(OFFCHAIN);
    one_path.gas.base.retain(|b| !off(b));
    for e in DEBITS {
        assert!(
            figure(&one_path, e, Check::None).is_some(),
            "{e}: its PRECOMPILE row"
        );
        assert_eq!(figure(&one_path, e, eoa), None, "{e}: another path's row");
    }
    let of = |f: Option<Figure>| f.map(|f| (f.regular, f.whole)).unwrap();
    let byte = gas::tx_gas(&c.gas, &[], &[]).unwrap().standard_byte;
    let holder = c.gas.verify.iter().find(|v| v.signer == MLDSA65).unwrap();
    let (delta, sig) = (holder.gas + holder.margin, holder.sig_bytes);
    assert_eq!(
        check(&c, one(MLDSA65)),
        Check::Of {
            gas: delta,
            bytes: sig
        },
        "the kind's own row, a difference to the native check"
    );
    for e in DEBITS {
        // the measured row of an `OFFCHAIN` token: its verdict was checked once, by a native key
        let mut rows = c.gas.base.iter();
        let row = rows.find(|b| b.key() == (e, "pqz", false) && off(b));
        let row = row.unwrap_or_else(|| panic!("{e}: no row"));
        let legs = row
            .per_item
            .as_ref()
            .map_or((0, 0), |p| (p.gas * 2, p.regular.unwrap() * 2));
        let more =
            row.ua_extra.unwrap_or(0) + 2 * (delta + sig * byte) + 21_000 + (1_000 + 96) * byte;
        let base = of(figure(&c, e, eoa));
        assert_eq!(
            base,
            (
                row.regular.unwrap() + legs.1 + more,
                row.gas + legs.0 + more
            ),
            "{e}: an EOA's check is in the row, and only there"
        );
        let msig = |n| Verifier::Msig {
            version: 0,
            threshold: n,
            slots: reached(&w, &[MLDSA65; 3]),
        };
        for v in [one(MLDSA65), one(0x0132), msig(1), msig(2)] {
            let k = check(&c, v.clone());
            let Check::Of { gas, bytes } = k else {
                panic!("{v:?}")
            };
            assert!(gas > 100_000, "{v:?}: {gas}");
            let more = gas + (bytes - 96) * byte;
            assert_eq!(
                of(figure(&c, e, k)),
                (base.0 + more, base.1 + more),
                "{e}: {v:?}"
            );
        }
        assert!(
            of(figure(&c, e, check(&c, msig(2)))).0 > of(figure(&c, e, check(&c, msig(1)))).0,
            "{e}: each slot that signs"
        );
        assert_eq!(figure(&c, e, Check::Unquoted), None, "{e}");
    }
    // both slots sign and both are checked, of one kind or of two: 15,000 and 11,443 a slot, 174,000 the one kind and 2,356,000 the
    // other, and the memory of their bytes, 1,512 and 586
    for (kinds, gas, bytes) in [
        ([MLDSA65, MLDSA65], 387_398, 7_040),
        ([MLDSA65, 0x0132], 2_568_472, 4_384),
    ] {
        let v = Verifier::Msig {
            version: 0,
            threshold: 2,
            slots: reached(&w, &kinds),
        };
        let k = check(&c, v);
        assert_eq!(k, Check::Of { gas, bytes }, "{kinds:x?}");
        let (r, t) = of(figure(&c, "mtxUnshield", eoa));
        let more = gas + (bytes - 96) * byte;
        let got = of(figure(&c, "mtxUnshield", k));
        assert_eq!(got, (r + more, t + more), "{kinds:x?}: the quote");
    }
    let mut bare = c.clone();
    bare.gas.verify.retain(|v| v.signer != MLDSA65);
    assert_eq!(check(&bare, one(MLDSA65)), Check::Unquoted);
    // no verdict, no part of one: its row, the transaction's own part and its signer's one check
    let row = c.gas.base.iter();
    let row = row
        .clone()
        .find(|b| b.key() == ("mtxRollOver", "pqz", false));
    let (_, whole) = of(figure(&c, "mtxRollOver", Check::None));
    let row = row.unwrap();
    let held = whole - row.gas - row.ua_extra.unwrap() - 21_000 - 1_000 * byte;
    let own = c.gas.verify.iter().filter(|v| v.signer == MLDSA65);
    let mut own = own.map(|v| v.gas + v.margin + v.sig_bytes * byte);
    assert!(own.any(|v| v == held), "{held}");

    // the caps, at the figure and one under it: no debit that fits is refused, none that does not is sent
    let k = check(&c, one(MLDSA65));
    let (regular, whole) = of(figure(&c, "mtxUnshield", k));
    let l = crate::Limits::default();
    c.tx_gas_cap = Some(regular);
    assert!(crate::op::quote::above_caps(&l, &c, regular, whole, whole, whole).is_ok());
    c.tx_gas_cap = Some(regular - 1);
    let r = crate::op::quote::above_caps(&l, &c, regular, whole, whole, whole);
    assert_eq!(r.err().map(|e| e.code()), Some("GasAboveTxCap"));
}

/// On PQZ a signed roll-over has a second check, the holder's `ownerSig` of its UA's own kind: its row holds neither.
#[test]
fn a_signed_roll_over_has_two_checks_of_its_holder() {
    use crate::op::gas::statement;
    assert_eq!(statement("mtxRollOverSigned", "pqz"), Some(false));
    assert_eq!(statement("mtxRollOver", "pqz"), None);
    assert_eq!(statement("mtxRollOverSigned", "zether"), None);
}
