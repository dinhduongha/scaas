// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's refusals no other test shows through the binary (the Zether L6 plan's Task 15; CLI-CMD-0001, CLI-SDK-0013): each by the
//! SDK's own name with exit code 1, nothing asked, posted or sent, beside the same call taken. The record of all of them is
//! `runs/2026-12-09-zether-pool-l6-refusals.txt`. UNAUDITED.
use super::super::super::exit_tests::cmd;
use super::super::super::zether_world::be;
use super::op::ask;
use super::*;

/// `w`'s chain profile changed by `f`, for the runs after it.
fn profile(w: &World, f: impl FnOnce(&mut Value)) {
    let mut v: Value = serde_json::from_slice(&std::fs::read(&w.base[4]).unwrap()).unwrap();
    f(&mut v["chain_profiles"][0]);
    std::fs::write(&w.base[4], v.to_string()).unwrap();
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
    profile(&p.w, |v| v["tx_gas_cap"] = json!(100_000));
    refused("GasAboveTxCap", &[of("withdraw", &r)]);
    refused("TX_EXCEEDS_CHAIN_LIMIT", &[of("tax-review", &t)]);
    std::fs::write(&p.w.base[4], &whole).unwrap();
    profile(&p.w, |v| v["gas_opt_in"] = json!([]));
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
