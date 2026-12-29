// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool's refusals no other test shows through the binary (PQZ pool L6 Task 15; PQP-0116, CLI-CMD-0001, CLI-SDK-0013): each by
//! the SDK's own name with exit code 1, nothing asked, posted or sent, beside the same call taken. The record of all of them is
//! `runs/2026-12-09-pqz-pool-l6-refusals.txt`. UNAUDITED.
use super::pqz_deposit_tests::asked;
use super::pqz_read_tests::cmd;
use super::pqz_receive_tests::{on, world};
use super::pqz_view_key_tests::kems;
use super::pqz_withdraw_tests::{next, Ops};
use super::pqz_world as pqz;
use super::receive_tests::paid;
use super::registry_world::*;
use super::withdraw_tests::op_of;
use super::zether_world::{add, be, hex, map_slot, put, unhex};
use super::*;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Each of `all` ended in `name` with exit code 1 and showed nothing to confirm.
fn refused(name: &str, all: &[Output]) {
    for o in all {
        let said = (code(o), o.status.code(), out(o));
        assert_eq!(said, (name.into(), Some(1), String::new()), "{}", err(o));
    }
}

/// `w`'s chain profile changed by `f` for the runs of `of`.
fn under<T>(w: &World, f: impl FnOnce(&mut Value), of: impl FnOnce() -> T) -> T {
    let whole = std::fs::read(&w.base[4]).unwrap();
    pqz::chain_profile(w, f);
    let t = of();
    std::fs::write(&w.base[4], whole).unwrap();
    t
}

/// The files under `d` with their bytes.
fn files(d: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut all = BTreeMap::new();
    for e in std::fs::read_dir(d).unwrap() {
        let p = e.unwrap().path();
        match p.is_dir() {
            true => all.extend(files(&p)),
            false => drop(all.insert(p.clone(), std::fs::read(&p).unwrap())),
        }
    }
    all
}

/// A withdraw's: a hidden payout's request without a payout key, the gas of the chain profile, a
/// token whose verifier's signers have no path, the token's catalogue, the keys of a session that did not scan.
#[test]
fn a_pqz_withdraws_refusals_keep_their_names() {
    let fees = [json!({"fee": "2", "feeA": "2", "feeB": "3"})];
    // the hidden payout the reference table prices: an audited token without the link
    let p = Ops::on("pqz-rf-withdraw", &fees, |w, s| {
        pqz::audited(w, s, ua(ED25519));
        s.link = false;
    });
    let public = p.ask("30", &p.by("2"));
    let of = |r: &Value| p.withdraw(r, "y\n");
    let hidden = |to: Value| {
        let mut r = p.ask("30", &json!({"Relayer": {"relayer": p.relayers(true)[0]}}));
        r["payout"] = json!({"Hidden": {"request": to.to_string()}});
        r
    };
    let (plain, good) = {
        let s = p.s.lock().unwrap();
        (pqz::request(&s, P256, 3), pqz::payout_request(&s, P256, 3))
    };
    refused("PayoutBundleRequired", &[of(&hidden(plain))]);

    refused(
        "GasAboveTxCap",
        &[under(
            &p.w,
            |v| v["tx_gas_cap"] = json!(100_000),
            || of(&hidden(good.clone())),
        )],
    );
    // room for step A, none for the state its step B writes
    let block = |n| std::mem::replace(&mut p.w.chain.lock().unwrap().block_gas_limit, n);
    let limit = block(25_000_000);
    refused("AnonContinuationUnfit", &[of(&hidden(good.clone()))]);
    block(limit);
    let unmeasured = under(
        &p.w,
        |v| v["gas_opt_in"] = json!([]),
        || of(&hidden(good.clone())),
    );
    refused("GasUnquoted", &[unmeasured]);

    // the factory's record of the token
    let mut key = [0; 32];
    key[12..].copy_from_slice(&unhex(TOKEN));
    let at = add(&map_slot(&key, &be(8)), 1);
    let was = {
        let mut c = p.w.chain.lock().unwrap();
        c.storage
            .insert((World::FACTORY.into(), hex(&at)), hex(&[0; 32]))
    };
    let scan = || cmd(&p.w, "scan", &["--req", &p.req().to_string()]);
    refused("TokenUncatalogued", &[scan(), of(&public)]);
    p.w.chain
        .lock()
        .unwrap()
        .storage
        .insert((World::FACTORY.into(), hex(&at)), was.unwrap());
    assert_eq!(p.posts(), [0]);

    // the same calls, taken
    op_of(&of(&hidden(good)));
    let op = op_of(&of(&public));
    assert_eq!(p.posts(), [2]);
    refused(
        "WalletLocked",
        &[asked(&p.w, "withdraw-next", &json!({"op": op}), "y\n")],
    );
    let o = p.attempt(next(&op), "y\n");
    assert_eq!(code(&o), "NoFreeRelayer", "scanned: {}", err(&o));
    // a verifier whose signers the chain profile gives no path
    pqz::offchain(&p.w, TOKEN, [9; 20]);
    refused("SignerPathUnconfigured", &[of(&public)]);
    assert_eq!((p.posts(), p.sent()), (vec![2], 0));
}

/// A hidden payout's request whose payout key is not the one the chain showed for its UA and version: a payout to it landed and was
/// scanned before. The same request with that key is asked about.
#[test]
fn a_payout_key_that_is_not_the_held_one_is_refused() {
    let fees = [json!({"fee": "2", "feeA": "2", "feeB": "3"})];
    let mut p = Ops::on("pqz-rf-key", &fees, |w, s| {
        pqz::audited(w, s, ua(ED25519));
        s.link = false;
        pqz::holds(w, s, P256, 1000);
    });
    let good = pqz::payout_request(&p.s.lock().unwrap(), P256, 3);
    let hidden = |p: &Ops, to: &Value| {
        let mut r = p.ask("30", &json!({"Relayer": {"relayer": p.relayers(true)[0]}}));
        r["payout"] = json!({"Hidden": {"request": to.to_string()}});
        r
    };
    op_of(&p.withdraw(&hidden(&p, &good), "y\n"));
    let scan = p.lands(0);
    let notes = scan["notes"].as_array().unwrap();
    let spend = notes.iter().find_map(|n| n["spends"].get(0)).unwrap();
    op_of(&p.owed(&spend["nullifier"], json!("Relayer"), "y\n"));
    let scan = p.lands(0);
    let mut left = scan["notes"].as_array().unwrap().iter();
    p.note = left.find(|n| n["state"] == "Spendable").unwrap().clone();
    let pk = wallet().pqz_key(1, 0).unwrap().pk();
    let hash = scaas_ua::key_hash_of(0x0142, &pk).unwrap().unwrap();
    let mut unlike = good.clone();
    (unlike["bundle"]["pqzKey"], unlike["bundle"]["pqzKeyHash"]) =
        (json!(hex(&pk)), json!(hex(&hash)));
    let o = p.withdraw(&hidden(&p, &unlike), "y\n");
    refused("PayoutBundleMismatch", &[o]);
    let o = p.withdraw(&hidden(&p, &good), "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    assert_eq!(p.posts(), [2]);
}

/// The receiver's: a version the registry does not list, the sealed list put back older, a version of another pool, a key the registry
/// lists that is not this seed's, a published request that does not verify.
#[test]
fn a_pqz_receivers_refusals_keep_their_names() {
    let (w, r) = world("pqz-rf-receive", &[1, 7], Some(1));
    pqz::pool(&w, TOKEN).lock().unwrap().kems = kems(&[1, 7]);
    let plan =
        |call: &str, v: u64, publish: bool, a: &str| asked(&w, call, &paid(&w, v, publish), a);
    let own = |version: u64| {
        let of = json!([{"chain_uid": fake_chain::uid(), "token": TOKEN, "version": version}]);
        on(
            &w,
            "dedications-confirm",
            &["--entries", &of.to_string()],
            "y\n",
        )
    };
    // the entries are asked for before any read, so the refusal follows the prompt
    let o = own(9);
    assert_eq!((code(&o), o.status.code()), ("Argument".into(), Some(1)));
    assert_eq!(lines(&o).len(), 1, "more than the question: {}", out(&o));
    assert_eq!(code(&own(7)), "Ok");
    // the sealed list put back older than its head, one file of the profile at a time
    let versions = || plan("versions", 7, false, "");
    let was = files(w.base[2].as_ref());
    assert_eq!(code(&own(7)), "Ok");
    let mut said = vec![];
    for (f, now) in files(w.base[2].as_ref()) {
        if let Some(older) = was.get(&f).filter(|b| **b != now) {
            std::fs::write(&f, older).unwrap();
            said.push(versions());
            std::fs::write(&f, now).unwrap();
        }
    }
    said.retain(|o| code(o) == "PoolIndexRefused");
    assert!(!said.is_empty(), "no file is the list's");
    refused("PoolIndexRefused", &said);
    assert_eq!(code(&versions()), "Ok");
    let ask = |v: u64| plan("request", v, false, "y\n");
    refused(
        "KemVersionDedicated",
        &[ask(1), plan("publish-kem", 1, true, "y\n")],
    );
    assert_eq!(code(&ask(7)), "Ok");
    // the hash the registry lists of version 7, the pool's family
    let at = map_slot(&be(7), &map_slot(&be(2), &map_slot(&ua(P256), &be(28))));
    put(&w.chain, World::REGISTRY, &at, &[3; 32]);
    refused("KemKeyNotOwn", &[ask(7)]);
    let of = json!({"chain": "local", "payee": hex(&ua(P256)), "token": TOKEN});
    refused(
        "AnonRequestUnverified",
        &[asked(&w, "published-request", &of, "")],
    );
    assert!(r.lock().unwrap().sent.is_empty() && w.chain.lock().unwrap().sent.is_empty());
}
