// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T18b: the governance-delay sentence over every bit of `smartcontracts/vectors/governance/governance_bits.json`, the
//! token's and its factory's values read from the fake chain of `tests/common` (local only). A failed read is an error, never
//! a guessed "at once". And the records of administrative acts read from state (PFS-0020 to PFS-0024), over the rows
//! `smartcontracts/vectors/governance/regulated_kat.json` holds of a real token.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::expect_used)]

#[path = "common/fake_chain.rs"]
mod fake_chain;

use fake_chain::{fake, keccak_hex, serve, Fake, CHAIN_ID};
use scaas_sdk::admin::delay::{DelaySentence, HolderKind};
use scaas_sdk::vault::MemoryStore;
use scaas_sdk::{
    ChainProfile, EndpointConfig, Family, Finality, Limits, RuntimeChoice, Sdk, SdkConfig,
};
use serde_json::Value;
use std::sync::Arc;

const TOKEN: &str = "0x5ca00000000000000000000000000000000000a1";
const FACTORY: &str = "0x5ca000000000000000000000000000000000f0f0";

fn sel(sig: &str) -> String {
    keccak_hex(sig.as_bytes())[..10].to_string()
}

fn w(x: u64) -> String {
    format!("0x{x:064x}")
}

/// The views of the token and its factory: `notice` and `grant` delays, the locked word, the admin.
fn views(c: &Fake, notice: u64, grant: u64, locked: &str, admin: &str) {
    let mut c = c.lock().unwrap();
    c.answers.clear();
    let f = format!("0x{:0>64}", &FACTORY[2..]);
    c.answers.push((TOKEN.into(), sel("factory()"), f));
    c.answers
        .push((FACTORY.into(), sel("noticePeriod()"), w(notice)));
    c.answers
        .push((TOKEN.into(), sel("grantDelay()"), w(grant)));
    c.answers
        .push((TOKEN.into(), sel("lockedFeatures()"), locked.into()));
    c.answers.push((TOKEN.into(), sel("admin()"), admin.into()));
    info(&mut c, 1);
}

/// The factory's `infoOf(TOKEN)`: `(addr, creatorId, contractClass)` with class `class` (T26 A2-3).
fn info(c: &mut fake_chain::Chain, class: u64) {
    c.answers
        .retain(|(to, s, _)| !(to == FACTORY && s.starts_with(&sel("infoOf(address)"))));
    let a = format!("{:0>64}", &TOKEN[2..]);
    c.answers.push((
        FACTORY.into(),
        sel("infoOf(address)"),
        format!("0x{a}{:064x}{class:064x}{}", 0, "0".repeat(4 * 64)),
    ));
}

async fn setup() -> (Arc<Sdk>, Fake) {
    setup_with(Some(FACTORY.into())).await
}

async fn setup_with(factory: Option<String>) -> (Arc<Sdk>, Fake) {
    let chain = fake();
    let url = serve(chain.clone()).await;
    // the chain's word, derived from the fake's block 0 (NET-ALL-0022)
    let genesis = fake_chain::uid_of(&chain.lock().unwrap().genesis);
    let chain_profile = ChainProfile {
        key: "local".into(),
        family: Family::Evm,
        chain_id: Some(CHAIN_ID),
        chain_uid: genesis,
        rpc: vec![EndpointConfig {
            url,
            class: scaas_rpc::Class::Named,
            label: None,
            auth: None,
        }],
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: vec![],
        registry: None,
        factory,
        router: None,
        finality: Finality::Finalized,
        tx_gas_cap: None,
        tokens: vec![],
        gas: Default::default(),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        gas_opt_in: vec![],
        dexes: vec![],
        wrappers: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    };
    let sdk = Sdk::open(SdkConfig {
        chain_profiles: vec![chain_profile],
        store: MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    (sdk, chain)
}

fn bits() -> Vec<(u16, bool)> {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../../smartcontracts/vectors/governance/governance_bits.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    v["bits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| {
            let s = &b["sentences"];
            let marked = ["atOnce", "singleKey", "locked"]
                .iter()
                .all(|k| s.get(k).is_some());
            (b["bit"].as_u64().unwrap() as u16, marked)
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn every_bit_has_its_named_sentence() {
    let (sdk, chain) = setup().await;
    let a = sdk.admin();
    let zero = w(0);
    let bits = bits();
    assert!(bits.iter().any(|(_, m)| *m), "the table marks a bit");
    for (bit, marked) in bits {
        let ask = |h| a.governance_delay("local".into(), TOKEN.into(), bit, h);
        if !marked {
            views(&chain, 0, 0, &zero, &zero);
            assert_eq!(
                ask(None).await.unwrap(),
                [DelaySentence::NoDelay],
                "bit {bit}"
            );
            continue;
        }
        // the longer of the factory's notice and the token's grant delay, each read
        views(&chain, 7_200, 3_600, &zero, &w(1));
        assert_eq!(
            ask(None).await.unwrap(),
            [DelaySentence::After { delay: 7_200 }]
        );
        views(&chain, 600, 86_400, &zero, &w(1));
        assert_eq!(
            ask(None).await.unwrap(),
            [DelaySentence::After { delay: 86_400 }]
        );
        // both 0: at once; a single-key holder adds its sentence (never read as "at once")
        views(&chain, 0, 0, &zero, &w(1));
        assert_eq!(ask(None).await.unwrap(), [DelaySentence::AtOnce]);
        views(&chain, 0, 3_600, &zero, &w(1));
        assert_eq!(
            ask(Some(HolderKind::SingleKey)).await.unwrap(),
            [
                DelaySentence::After { delay: 3_600 },
                DelaySentence::SingleKey
            ]
        );
        assert_eq!(
            ask(Some(HolderKind::Threshold)).await.unwrap(),
            [DelaySentence::After { delay: 3_600 }]
        );
        // locked: the bit locked and the admin gone; the bit locked with an admin is not
        let locked = format!("0x{:064x}", 1u128 << bit);
        views(&chain, 0, 3_600, &locked, &zero);
        assert_eq!(
            ask(None).await.unwrap(),
            [DelaySentence::After { delay: 3_600 }, DelaySentence::Locked]
        );
        views(&chain, 0, 3_600, &locked, &w(1));
        assert_eq!(
            ask(None).await.unwrap(),
            [DelaySentence::After { delay: 3_600 }]
        );
    }
    // a bit the table does not know
    let r = a
        .governance_delay("local".into(), TOKEN.into(), 200, None)
        .await
        .unwrap();
    assert_eq!(r, [DelaySentence::Unknown]);
}

/// A read that fails (the factory answers nothing) is an error, never a guessed "at once".
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_read_is_an_error() {
    let (sdk, chain) = setup().await;
    let marked = bits().into_iter().find(|(_, m)| *m).unwrap().0;
    views(&chain, 0, 0, &w(0), &w(1));
    chain
        .lock()
        .unwrap()
        .answers
        .retain(|(to, _, _)| to != FACTORY);
    let r = sdk
        .admin()
        .governance_delay("local".into(), TOKEN.into(), marked, None)
        .await;
    assert!(r.is_err(), "{r:?}");
    // the notice period's read alone failing (the factory's class read answers): an error, never a delay of 0
    views(&chain, 0, 0, &w(0), &w(1));
    chain
        .lock()
        .unwrap()
        .answers
        .retain(|(to, s, _)| !(to == FACTORY && *s == sel("noticePeriod()")));
    let r = sdk
        .admin()
        .governance_delay("local".into(), TOKEN.into(), marked, None)
        .await;
    assert!(r.is_err(), "{r:?}");
    // the control: every view answering, a delay of 0
    views(&chain, 0, 0, &w(0), &w(1));
    assert!(sdk
        .admin()
        .governance_delay("local".into(), TOKEN.into(), marked, None)
        .await
        .is_ok());
}

/// T26 A2-2 / A2-3: one logical read at the final block (every `eth_call` pinned to a block hash); a token whose `factory()` is
/// not the chain profile's, or that the factory did not catalogue as a token, or a chain profile without a factory, is `TokenUncatalogued`.
#[tokio::test(flavor = "multi_thread")]
async fn the_token_is_the_profile_factorys() {
    let (sdk, chain) = setup().await;
    let marked = bits().into_iter().find(|(_, m)| *m).unwrap().0;
    let admin = sdk.admin();
    let ask = || admin.governance_delay("local".into(), TOKEN.into(), marked, None);
    views(&chain, 0, 3_600, &w(0), &w(1));
    chain.lock().unwrap().requests.clear();
    assert_eq!(
        ask().await.unwrap(),
        [DelaySentence::After { delay: 3_600 }]
    );
    let calls: Vec<String> = chain
        .lock()
        .unwrap()
        .requests
        .iter()
        .filter(|r| r.contains("eth_call"))
        .cloned()
        .collect();
    assert_eq!(calls.len(), 6, "{calls:?}");
    assert!(calls.iter().all(|r| r.contains("blockHash")), "{calls:?}");
    // another class
    info(&mut chain.lock().unwrap(), 2);
    assert!(matches!(
        ask().await,
        Err(scaas_sdk::SdkError::TokenUncatalogued)
    ));
    // another factory
    views(&chain, 0, 3_600, &w(0), &w(1));
    {
        let mut c = chain.lock().unwrap();
        c.answers
            .retain(|(to, s, _)| !(to == TOKEN && *s == sel("factory()")));
        c.answers.push((TOKEN.into(), sel("factory()"), w(0xf1)));
    }
    assert!(matches!(
        ask().await,
        Err(scaas_sdk::SdkError::TokenUncatalogued)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_profile_without_a_factory_names_no_token() {
    let (sdk, chain) = setup_with(None).await;
    let marked = bits().into_iter().find(|(_, m)| *m).unwrap().0;
    views(&chain, 0, 0, &w(0), &w(1));
    let r = sdk
        .admin()
        .governance_delay("local".into(), TOKEN.into(), marked, None)
        .await;
    assert!(
        matches!(r, Err(scaas_sdk::SdkError::TokenUncatalogued)),
        "{r:?}"
    );
}

fn kat() -> Value {
    let path = "../../smartcontracts/vectors/governance/regulated_kat.json";
    let path = format!("{}/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// PFS-0021: each stored order as the token answers it; "none given" is a JSON null, never a zero hash. No log is asked for.
#[tokio::test(flavor = "multi_thread")]
async fn a_recorded_order_is_read_from_state() {
    let (sdk, chain) = setup().await;
    let a = sdk.admin();
    let rows = kat()["orders"].as_array().unwrap().clone();
    assert_eq!(rows.len(), 3);
    let id = rows[0]["recordId"].as_str().unwrap().to_string();
    let ask = |id: &str| a.order_record("local".into(), TOKEN.into(), id.into());
    for r in &rows {
        views(&chain, 0, 0, &w(0), &w(1));
        let row = (TOKEN.into(), sel("order(bytes32)"), text(&r["abi"]));
        chain.lock().unwrap().answers.push(row);
        let got = ask(r["recordId"].as_str().unwrap()).await.unwrap().unwrap();
        let got = serde_json::to_value(got).unwrap();
        for (k, of) in [
            ("subject", "subject"),
            ("beneficiary", "beneficiary"),
            ("revoked", "revoked"),
            ("max_amount", "maxAmount"),
            ("executed", "executed"),
            ("order_id", "orderId"),
            ("document_hash", "documentHash"),
            ("reason_ref", "reasonRef"),
        ] {
            assert_eq!(got[k], r[of], "{}: {k}", r["name"]);
        }
        assert_eq!(got["freeze_until"].to_string(), text(&r["freezeUntil"]));
    }
    assert!(rows.iter().any(|r| r["documentHash"].is_null()));
    assert!(rows.iter().any(|r| r["reasonRef"].is_string()));
    let sent = |of: &str| {
        let c = chain.lock().unwrap();
        c.requests.iter().filter(|r| r.contains(of)).count()
    };
    assert_eq!(sent("eth_getLogs") + sent("eth_getTransaction"), 0);
    // no order under that id
    views(&chain, 0, 0, &w(0), &w(1));
    let none = format!("0x{}", "0".repeat(9 * 64));
    let row = (TOKEN.into(), sel("order(bytes32)"), none);
    chain.lock().unwrap().answers.push(row);
    assert_eq!(ask(&id).await.unwrap(), None);
    // a contract the factory did not catalogue as a token; a node that does not answer; no id
    info(&mut chain.lock().unwrap(), 2);
    let r = ask(&id).await;
    assert!(matches!(r, Err(scaas_sdk::SdkError::TokenUncatalogued)));
    views(&chain, 0, 0, &w(0), &w(1));
    assert!(ask(&id).await.is_err());
    assert!(matches!(
        ask("0x01").await,
        Err(scaas_sdk::SdkError::Argument)
    ));
}

fn text(v: &Value) -> String {
    v.as_str().unwrap().into()
}

/// PFS-0024: the latest reference and act of a freeze record, of the pause and of an operator transfer, as a real token answers
/// them; no act is a JSON null.
#[tokio::test(flavor = "multi_thread")]
async fn the_latest_reference_is_read_from_state() {
    let (sdk, chain) = setup().await;
    let a = sdk.admin();
    let rows = kat()["records"].as_array().unwrap().clone();
    assert_eq!(rows.len(), 9);
    let account = kat()["orders"][0]["subject"].as_str().unwrap().to_string();
    let (at, token) = ("local".to_string(), TOKEN.to_string());
    let answers = |view: &str, abi: String| {
        views(&chain, 0, 0, &w(0), &w(1));
        let arg = if view == "regulatedConfig" {
            ""
        } else {
            "bytes32"
        };
        let row = (TOKEN.into(), sel(&format!("{view}({arg})")), abi);
        chain.lock().unwrap().answers.push(row);
    };
    for r in &rows {
        let view = r["view"].as_str().unwrap();
        answers(view, text(&r["abi"]));
        let (c, t, x) = (at.clone(), token.clone(), account.clone());
        let got = match view {
            "freezeOf" => serde_json::to_value(a.freeze_record(c, t, x).await.unwrap()),
            "regulatedConfig" => serde_json::to_value(a.pause_record(c, t).await.unwrap()),
            _ => {
                let got = a.operator_ref(c, t, x).await.unwrap();
                assert_eq!(
                    serde_json::to_value(got).unwrap(),
                    r["ref"],
                    "{}",
                    r["name"]
                );
                continue;
            }
        };
        let got = got.unwrap();
        let until = if view == "freezeOf" {
            "until"
        } else {
            "paused_until"
        };
        assert_eq!(got[until].to_string(), text(&r["until"]), "{}", r["name"]);
        assert_eq!(got["ref_id"], r["ref"], "{}", r["name"]);
        let acts: [Value; 4] = match view {
            "freezeOf" => [
                Value::Null,
                "Freeze".into(),
                "Unfreeze".into(),
                "Revocation".into(),
            ],
            _ => [Value::Null, "Pause".into(), "Unpause".into(), Value::Null],
        };
        let act = r["act"].as_u64().unwrap() as usize;
        assert_eq!(got["act"], acts[act], "{}", r["name"]);
    }
    // from the records alone: no log and no transaction is asked for
    let sent = chain.lock().unwrap().requests.join(" ");
    assert!(!sent.contains("eth_getLogs") && !sent.contains("eth_getTransaction"));
    // an act this build does not know is the node's failure, never "no act"
    let mut bad = text(&rows[0]["abi"]);
    bad.replace_range(bad.len() - 2.., "09");
    answers("freezeOf", bad);
    assert!(a
        .freeze_record(at.clone(), token.clone(), account)
        .await
        .is_err());
    // a leg disabled with a reason, and with none given
    for (reason, shown) in [(7, Some(w(7))), (0, None)] {
        views(&chain, 0, 0, &w(0), &w(1));
        let words = [1, 10_000, 5, 6, 0, reason].map(|x| format!("{x:064x}"));
        let row = (
            TOKEN.into(),
            sel("legOf(address)"),
            format!("0x{}", words.concat()),
        );
        chain.lock().unwrap().answers.push(row);
        let l = a
            .wrap_leg(at.clone(), token.clone(), FACTORY.into())
            .await
            .unwrap();
        assert_eq!((l.wrap_enabled, l.disable_reason), (false, shown));
        assert_eq!((&l.den[..], &l.reserve[..], l.decimals), ("10000", "5", 6));
    }
}
