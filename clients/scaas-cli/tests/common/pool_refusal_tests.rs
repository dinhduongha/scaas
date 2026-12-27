// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's refusals no other test shows through the binary (the Zether L6 plan's Task 15; CLI-CMD-0001, CLI-SDK-0013): each by the
//! SDK's own name with exit code 1, nothing asked, posted or sent, beside the same call taken. The record of all of them is
//! `runs/2026-12-09-zether-pool-l6-refusals.txt`. UNAUDITED.
use super::super::super::exit_tests::cmd;
use super::super::super::receive_tests::{on, paid as receiving, plan, world as receiving_world};
use super::super::super::registration_tests::review as registration;
use super::super::super::registry_world::ED25519;
use super::super::super::zether_world::be;
use super::op::ask;
use super::*;
use std::sync::Arc;

/// `w`'s chain profile changed by `f`, for the runs after it.
fn chain_profile(w: &World, f: impl FnOnce(&mut Value)) {
    let mut v: Value = serde_json::from_slice(&std::fs::read(&w.base[4]).unwrap()).unwrap();
    f(&mut v["chain_profiles"][0]);
    std::fs::write(&w.base[4], v.to_string()).unwrap();
}

/// The files under `d` with their bytes.
fn files(d: &std::path::Path) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut all = std::collections::BTreeMap::new();
    for e in std::fs::read_dir(d).unwrap() {
        let p = e.unwrap().path();
        match p.is_dir() {
            true => all.extend(files(&p)),
            false => drop(all.insert(p.clone(), std::fs::read(&p).unwrap())),
        }
    }
    all
}

/// A withdraw's and a taxed payment's: the recipient's key, the gas of the chain profile, the token's release and its catalogue, the
/// keys of a session that did not scan.
#[test]
fn a_withdraws_refusals_keep_their_names() {
    let (p, d) = world("rf-withdraw", &[5]);
    let r = ask(&p, false, &d, 0x77, ("30", "5"));
    let mut hidden = ask(&p, true, &d, 0, ("30", "5"));
    let y = hidden["y_rcpt"].take();
    hidden["y_rcpt"] = json!(hex(&wallet().zether_key(60, SELLER, USE_CONF).unwrap().y()));
    let of = |call: &str, r: &Value| once(&p.w, call, r, "y\n");
    refused(
        "AnonRecipientKeyMismatch",
        &[of("withdraw-hidden", &hidden)],
    );

    let mut t = pay(&p, &d, "p-1");
    // the form whose gas is measured
    t["reference"]["seal"] = json!("HandedOver");
    let t = json!({"req": t});
    let whole = std::fs::read(&p.w.base[4]).unwrap();
    chain_profile(&p.w, |v| v["tx_gas_cap"] = json!(100_000));
    refused("GasAboveTxCap", &[of("withdraw", &r)]);
    refused("TX_EXCEEDS_CHAIN_LIMIT", &[of("tax-review", &t)]);
    std::fs::write(&p.w.base[4], &whole).unwrap();
    chain_profile(&p.w, |v| v["gas_opt_in"] = json!([]));
    // a gateway's post has no gas of the user's to quote
    let own = json!({"SelfRelay": {"payer": {"Native": {"seed": p.w.seed, "network": "evm", "index": 0}}}}).to_string();
    let by = |r: &Value| {
        let line = prepared(cmd("withdraw", r), &[quote(&own)]);
        p.session(&line, "")
    };
    let o = by(&r);
    let said = (code(&o), o.status.code());
    assert_eq!(said, ("GasUnquoted".into(), Some(1)), "{}", err(&o));
    std::fs::write(&p.w.base[4], &whole).unwrap();
    assert_eq!(code(&by(&r)), "Ok");

    // the factory's record of the token, its release in the word's bytes 20 to 28
    let mut key = [0; 32];
    key[12..].copy_from_slice(&unhex(&p.token));
    let at = add(&map_slot(&key, &be(8)), 1);
    let record = |f: &dyn Fn(&mut W)| {
        let mut c = p.w.chain.lock().unwrap();
        let k = (World::FACTORY.to_owned(), hex(&at));
        let was = c.storage[&k].clone();
        let mut x = word(&json!(was));
        f(&mut x);
        c.storage.insert(k, hex(&x));
        word(&json!(was))
    };
    let was = record(&|x| x[20..28].copy_from_slice(&2u64.to_be_bytes()));
    let scan = || pool_cmd(&p.w, "scan", &["--req", &scan_req(&p.w, &p.token)]);
    refused("PoolReleaseUnsupported", &[scan(), of("withdraw", &r)]);
    record(&|x| *x = [0; 32]);
    refused("TokenUncatalogued", &[scan(), of("withdraw", &r)]);
    record(&|x| *x = was);
    assert_eq!(p.posts(), [0]);

    // the same calls, taken
    hidden["y_rcpt"] = y;
    assert_eq!(code(&of("tax-review", &t)), "Ok");
    op_of(&of("withdraw-hidden", &hidden));
    let op = op_of(&of("withdraw", &r));
    assert_eq!(p.posts(), [2]);
    refused("WalletLocked", &[of("withdraw-next", &json!({"op": op}))]);
    let o = p.attempt(next(&op), "y\n");
    assert_eq!(code(&o), "NoFreeRelayer", "scanned: {}", err(&o));
    assert_eq!(p.posts(), [2]);
}

/// The receiver's: a version of the registry that is not this seed's, one it does not list, one the token does not go by, a sealed
/// list put back older, a published request that does not verify; a registry of an older release and one whose write does not fit the block's share.
#[test]
fn a_receivers_refusals_keep_their_names() {
    let (w, r) = receiving_world("rf-receive", &[1, 7], Some(1));
    let ask = |v: u64| plan(&w, "request", &receiving(&w, v, false), "y\n");
    let own = |version: u64| {
        let of = json!([{"chain_uid": fake_chain::uid(), "token": TOKEN, "version": version}]);
        on(
            &w,
            "dedications-confirm",
            &["--entries", &of.to_string()],
            "y\n",
        )
    };
    refused("Argument", &[own(9)]);
    assert_eq!(code(&own(7)), "Ok");
    // the sealed list put back older than its head, one file of the profile at a time
    let versions = || plan(&w, "versions", &receiving(&w, 7, false), "");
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
    let publish = plan(&w, "publish-kem", &receiving(&w, 1, true), "y\n");
    refused("KemVersionDedicated", &[publish]);
    refused("KemVersionDedicated", &[ask(1)]);
    assert_eq!(code(&ask(7)), "Ok");
    // the hash the registry lists of version 7
    let at = map_slot(&be(7), &map_slot(&be(1), &map_slot(&ua(P256), &be(28))));
    put(&w.chain, World::REGISTRY, &at, &[3; 32]);
    refused("KemKeyNotOwn", &[ask(7)]);
    let payee = hex(&ua(P256));
    let args = ["--chain", "local", "--payee", &payee, "--token", TOKEN];
    refused(
        "AnonRequestUnverified",
        &[pool_cmd(&w, "published-request", &args)],
    );

    let kems =
        r#"{"pqz_key":false,"kem":false,"payment_kem":{"zether_pool":true,"pqz_pool":false}}"#;
    {
        let mut r = r.lock().unwrap();
        r.registered = false;
        r.kem.clear();
    }
    let review = || registration(&w, ED25519, kems);
    let writes = || {
        let o = review();
        assert_eq!(code(&o), "Ok", "{}", err(&o));
        lines(&o)[0]["value"]["writes"].as_array().unwrap().clone()
    };
    let gas = |x: &Value| x["gas"]["gas"].as_u64().unwrap();
    let one = writes();
    assert_eq!(one.len(), 1);
    // a block the whole is 70 % of takes it in two writes, one the larger of these is 70 % of in none
    let limit = |n: u64| w.chain.lock().unwrap().block_gas_limit = n / 70 * 100;
    limit(gas(&one[0]));
    let two = writes();
    assert_eq!(two.len(), 2);
    limit(two.iter().map(gas).max().unwrap());
    refused("GasAboveBlockShare", &[review()]);
    limit(140_000_000);
    let answers = w.chain.lock().unwrap().on_rpc.clone().unwrap();
    let families = hex(&scaas_ua::keccak256(b"paymentKemFamilies()"))[..10].to_owned();
    w.chain.lock().unwrap().on_rpc = Some(Arc::new(move |c, q| {
        let p = &q["params"][0];
        let data = p["input"].as_str().or(p["data"].as_str()).unwrap_or("");
        match data.starts_with(&families) {
            true => {
                Some(json!({"error": {"code": 3, "message": "execution reverted", "data": "0x"}}))
            }
            false => answers(c, q),
        }
    }));
    refused("RegistryReleaseUnsupported", &[review()]);
    assert!(r.lock().unwrap().sent.is_empty() && w.chain.lock().unwrap().sent.is_empty());
}
