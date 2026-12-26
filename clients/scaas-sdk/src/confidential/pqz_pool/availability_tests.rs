// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 32: the ragequit's fit per depositor kind, against the rows of L2's run on a real chain. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::panic)]
use super::super::world::World;
use super::*;
use crate::op::gas::{reference_file, with_tx};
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
        c.gas = with_tx(GasTable::parse(reference_file()).unwrap().rows);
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
            rooted: true,
            limit: 1 << 27,
            precompiled: vec![],
        };
        let hidden = payout == "hidden";
        let got = fit.exit((&w.sdk, &c), None, w.sdk.now(), &modes, (hidden, *kind));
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
    // two of the eight hidden shapes and one of the four public ones have a measured row
    let n = |hidden, got| seen.get(&(hidden, got)).copied().unwrap_or(0);
    assert_eq!((n(true, "GasUnquoted"), n(false, "GasUnquoted")), (30, 15));
    assert!(n(true, "AnonExitUnfit") >= 4, "{seen:?}");
    assert!(n(true, "fits") >= 4, "{seen:?}");
    assert_eq!(n(false, "fits"), 5);
}

/// PQP-0098: every transaction of the pool that carries a verdict, at its longest proof and the dearest list of the signers with a path:
/// a list the chain does not take is `NoFittingPath`, and the same one with a cheaper check goes on.
#[tokio::test(flavor = "multi_thread")]
#[cfg(feature = "pqz-set-n2304-kmax4096")]
async fn a_list_the_chain_refuses_is_named_for_every_entry() {
    use super::super::ask::Lean;
    use super::super::price::{Signer, Verifier};
    use super::super::verifier::Paths;
    use crate::records::Recs;
    const MLDSA65: u16 = 0x0131;
    let w = World::owner(false).await;
    let (chain_profile, ..) = evm(&w.sdk, "local").unwrap();
    let slot = |index: u16| Signer {
        index,
        ua: [index as u8 + 1; 32],
        kind: MLDSA65,
        weight: 1,
    };
    let slots: Vec<Signer> = (0..3).map(slot).collect();
    let e = scaas_rpc::Endpoint::new("http://127.0.0.1:9", scaas_rpc::Class::Named, None, None);
    let list = scaas_rpc::NodeList::new(
        vec![e.unwrap()],
        scaas_rpc::Policy::Failover,
        5_000,
        5_000,
        10_000,
    );
    let client = scaas_rpc::verify::VerifyClient::new(list.unwrap()).unwrap();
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
    drop(lock);
    let modes = Modes {
        offchain: true,
        ..Modes::default()
    };
    let fit = |limit| Fit {
        side: Some(Side {
            ua: [9; 32],
            epoch: 7,
            psid: [0x9c; 32],
            pool_psid: [0x1a; 32],
            tax_psid: None,
            pool_tax_psid: None,
            verifier: Verifier::Msig {
                version: 0,
                threshold: 2,
                slots: slots.clone(),
            },
            recs: Recs::of_list(vec![]),
        }),
        modes,
        rooted: true,
        limit,
        precompiled: vec![],
    };
    let priced = |check: u64| {
        let mut c = chain_profile.clone();
        c.gas = with_tx(GasTable::parse(reference_file()).unwrap().rows);
        c.gas.verify.retain(|v| v.signer == MLDSA65);
        c.gas.verify.truncate(1);
        for v in &mut c.gas.verify {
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
        // over by itself: not the verifier's, its quote says so
        assert_eq!(of(8_000_000, 1_000_000), "ok", "{e:?}");
        let mut c = priced(100_000);
        c.gas.base.retain(|b| b.kind != "pqz");
        assert!(
            fit(1 << 27).takes((&w.sdk, &c), &modes, e, 0).is_ok(),
            "{e:?}: no row"
        );
    }
}
