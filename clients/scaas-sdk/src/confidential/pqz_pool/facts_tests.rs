// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 26: a row ended by the pages of a fake node, over the scripted pool. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::super::ops::{Class, End, Ends, Path, PoolRow, Why};
use super::super::pages::SUNK;
use super::super::world::*;
use super::*;
use scaas_rpc::pool::BlockChoice;
use scaas_rpc::Purpose;

fn row(class: Class, ends: Ends) -> PoolRow {
    PoolRow {
        class,
        group: "g".into(),
        path: Path::Gateway,
        relayer: None,
        door: None,
        ends,
        from: (0, 0),
        until: None,
        n: 0,
        fee: 0,
        owes: (false, false),
        dead: false,
        variants: vec![],
    }
}

async fn run(w: &World, from: From) -> (Final, Option<From>) {
    let (_, _, pool) = crate::op::evm(&w.sdk, "local").unwrap();
    let (pool, lane) = (&pool, [(OWNER_UA, U256::ZERO)]);
    let lane = &lane;
    let a = pool.read_at_block(BlockChoice::Finalized, Purpose::Plain, |at| async move {
        since(pool, &at, TOKEN, from, lane).await
    });
    a.await.unwrap().value
}

#[tokio::test(flavor = "multi_thread")]
async fn a_row_ends_by_the_pages_since_its_prepare() {
    let mut w = World::owner(false).await;
    let a = w.sim.public(1_000);
    let sunk = w.sim.sunk(70, false, (1, 1));
    w.node.s.lock().unwrap().nonce = 4;
    w.land();
    let (f, more) = run(&w, (0, 0)).await;
    assert_eq!((f.deposits.len(), f.spends.len(), more), (2, 0, None));
    // step 2 of the deposit in the sink: live, then landed with its own leaf, and not with another
    let own = f.deposits[0].clone();
    assert_eq!(own.leaf.as_ref().map(Vec::len), Some(64));
    assert_eq!(f.deposits[1].leaf, None);
    let leaf = |l: Vec<u8>| Ends::StepTwo {
        deposit_no: sunk.no.into(),
        leaf: l,
    };
    let live = row(Class::StepTwo, leaf(vec![0; 64]));
    assert_eq!(live.at(&f).unwrap(), End::Live);

    // the public deposit: its record and the depositor's nonce past its own
    let public = |nonce: u64| Ends::PublicDeposit {
        depositor: OWNER_UA,
        batch: [0; 32],
        nonce: U256::from(nonce).to_be_bytes(),
        salt: own.salt,
        commitment: own.commitment.clone(),
    };
    let deposit = |n| row(Class::PublicDeposit, public(n)).at(&f).unwrap();
    assert_eq!((deposit(3), deposit(4)), (End::Landed, End::Live));

    w.sim.completed(&sunk);
    let from = (f.deposits.len() as u64, 0);
    w.sim.mine(&a, 91, How::Public, Change::Kept);
    w.land();
    let (f, _) = run(&w, (0, 0)).await;
    let written = f.deposits[1].leaf.clone().unwrap();
    let step_two = |l| row(Class::StepTwo, leaf(l)).at(&f).unwrap();
    assert_eq!(step_two(written), End::Landed);
    assert_eq!(step_two(vec![0; 64]), End::Consumed(Why::AnotherSpend));

    // the withdraw: the record's own values with the leaf at its change index
    let (s, sim) = (f.spends[0].clone(), w.sim.spends[0]);
    let change = el(&digest(&w.sim.hist.leaves[&sim.change_index])).to_vec();
    assert_eq!((s.w, s.fee, &s.change), (91, 11, &change));
    let spend = |salt| Ends::FirstSpend {
        key: sim.key,
        event: 1,
        salt,
        w: 91,
        fee: 11,
        recipient: OTHER,
        change: change.clone(),
    };
    let withdraw = |salt| row(Class::FirstSpend, spend(salt)).at(&f).unwrap();
    assert_eq!(withdraw(sim.salt), End::Landed);
    assert_eq!(withdraw([0xee; 16]), End::Consumed(Why::AnotherSpend));

    // a row prepared later asks for no record before it, and for every one after it, the leaf of each
    w.asked();
    let (g, _) = run(&w, from).await;
    assert_eq!((g.deposits.len(), g.spends.len()), (0, 1));
    let asked = w.asked();
    assert!(
        !asked.iter().any(|l| l.starts_with("deposits")),
        "{asked:?}"
    );
    let leaf = format!("leaves {}+1", sim.change_index);
    assert_eq!(asked, ["spends 0+1".to_string(), leaf]);
}

/// More records than one run reads: the runs together are the whole list, its last record in them.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_wait_is_read_in_runs() {
    let mut w = World::owner(false).await;
    w.sim.sunk(70, false, (1, 1));
    w.land();
    {
        let mut s = w.node.s.lock().unwrap();
        let mut d = s.deposits[0].clone();
        assert_eq!(d.status, SUNK);
        d.salt = [9; 16].into();
        s.deposits = vec![d; RUN as usize + 3];
        s.deposits.last_mut().unwrap().salt = [8; 16].into();
    }
    let (first, next) = run(&w, (0, 0)).await;
    assert_eq!((first.deposits.len() as u64, next), (RUN, Some((RUN, 0))));
    let at = first.block;
    w.later();
    let (last, end) = run(&w, next.unwrap()).await;
    assert_eq!((last.deposits.len(), end), (3, None));
    let (now, all) = (last.block, first.and(last));
    assert!(now > at);
    assert_eq!((all.first, all.block), (at, now), "each deposit read once");
    assert_eq!(all.deposits.len() as u64, RUN + 3);
    let d = all.deposits.last().unwrap();
    assert_eq!((d.no, d.salt), (RUN + 2, [8; 16]));
}
