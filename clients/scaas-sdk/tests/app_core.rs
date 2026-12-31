// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T21 (spec §12; CLI-SDK-0019, CLI-SDK-0020): the `app_core` surface. A scope's label prefixes (`AppLabelRefused` for an
//! overlap, either order), handles of one usage that never leave `scaas-ua` (`AppHandleForeign`, `AppKeyUsage`, revoked at the
//! seed's lock), plaintexts as `SecretBytes` only, the KEM wrap to the account's own key and back, the app root key, and app
//! record signing on both paths with the review and each refusal by name beside its control. Local only (no chain is read: a
//! chain-bound UA-key record needs the chain profile alone).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]
#[path = "common/prepared.rs"]
mod prepared;
use prepared::SignPrepared as _;
use scaas_sdk::app_core::{AppCore, AppDesc, AppKeyUsage, AppNonce, AppPath};
use scaas_sdk::op::KeyRef;
use scaas_sdk::vault::{ImportWords, MemoryStore};
use scaas_sdk::{
    ChainProfile, EndpointConfig, Family, Finality, Limits, RuntimeChoice, Sdk, SdkConfig, SdkError,
};
use scaas_ua::wallet::{SecretBytes, Signer, Wallet};
use serde_json::json;
use std::sync::Arc;
use zeroize::Zeroizing;

const PASS: &str = "river-otter-7 ünï";
const REPO: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
const REGISTRY: &str = "0x5ca00000000000000000000000000000000000a1";
const TOKEN: &str = "0x5ca00000000000000000000000000000000000b2";
const APP_CONTRACT: &str = "0x00000000000000000000000000000000000000aa";
const CHAIN_ID: u64 = 31337;
const APP_ID: &str = "0x5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

fn sec(s: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
}
fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.map_or_else(|e| e.code(), |_| "Ok")
}
fn chain_profile() -> ChainProfile {
    ChainProfile {
        key: "local".into(),
        family: Family::Evm,
        chain_id: Some(CHAIN_ID),
        chain_uid: format!("0x{}", "60".repeat(32)),
        rpc: vec![EndpointConfig {
            url: "http://127.0.0.1:9".into(),
            class: scaas_rpc::Class::Named,
            label: None,
            auth: None,
        }],
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: vec![],
        registry: Some(REGISTRY.into()),
        factory: None,
        router: None,
        finality: Finality::Finalized,
        tx_gas_cap: None,
        gas: Default::default(),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        gas_opt_in: vec![],
        dexes: vec![],
        wrappers: vec![],
        tokens: vec![scaas_sdk::config::ListedToken {
            address: TOKEN.into(),
            symbol: "T".into(),
            decimals: 6,
        }],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    }
}
async fn sdk() -> (Arc<Sdk>, String) {
    let s = Sdk::open(SdkConfig {
        chain_profiles: vec![chain_profile()],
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
    let id = s
        .vault()
        .import_words(ImportWords {
            label: "main".into(),
            words: sec(REPO),
            vault_passphrase: sec(PASS),
        })
        .await
        .unwrap()
        .id;
    (s, id)
}
fn desc(app_id: Option<&str>, labels: &[&str]) -> AppDesc {
    AppDesc {
        app_id: app_id.map(str::to_string),
        name: "My App".into(),
        class: None,
        labels: labels.iter().map(|s| s.to_string()).collect(),
    }
}
fn ua(seed: &str, kind: u16) -> KeyRef {
    KeyRef::Ua {
        seed: seed.into(),
        kind,
        account: 0,
        index: 0,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn labels_scope_and_handles() {
    let (s, seed) = sdk().await;
    let a = AppCore::new(s.clone(), desc(Some(APP_ID), &["scaas/appa/v1/"])).unwrap();
    // an overlapping prefix, either order, refused; a disjoint one accepted; after a's drop the overlap is free
    assert_eq!(
        code(AppCore::new(s.clone(), desc(None, &["scaas/appa/"]))),
        "AppLabelRefused"
    );
    assert_eq!(
        code(AppCore::new(s.clone(), desc(None, &["scaas/appa/v1/x/"]))),
        "AppLabelRefused"
    );
    assert_eq!(
        code(AppCore::new(
            s.clone(),
            desc(None, &["scaas/b/", "scaas/b/c/"])
        )),
        "AppLabelRefused"
    );
    let b = AppCore::new(s.clone(), desc(None, &["scaas/appb/v1/"])).unwrap();
    assert_eq!(
        code(AppCore::new(
            s.clone(),
            desc(Some(&format!("0x{}", "00".repeat(32))), &["scaas/z/"])
        )),
        "Argument"
    );
    // handles: a labelled derivation, the label outside the prefix refused
    let k = a.random_key(&seed, AppKeyUsage::Derive).unwrap();
    let data = a
        .derive(
            vec![k.clone()],
            vec![],
            b"scaas/appa/v1/data".to_vec(),
            vec![1, 2],
            AppKeyUsage::Data,
            false,
        )
        .unwrap();
    assert_eq!(
        code(a.derive(
            vec![k.clone()],
            vec![],
            b"scaas/appb/v1/data".to_vec(),
            vec![],
            AppKeyUsage::Data,
            false
        )),
        "AppLabelRefused"
    );
    // seal / open: the plaintext out as SecretBytes only; another usage refused; another core's handle refused
    let ct = a
        .seal(
            data.clone(),
            AppNonce::Random,
            b"aad".to_vec(),
            b"secret note".to_vec(),
        )
        .unwrap();
    let pt = a
        .open(data.clone(), AppNonce::Random, b"aad".to_vec(), ct.clone())
        .unwrap();
    pt.with(|b| assert_eq!(b, b"secret note"));
    assert_eq!(
        code(a.open(k.clone(), AppNonce::Random, b"aad".to_vec(), ct.clone())),
        "AppKeyUsage"
    );
    assert_eq!(
        code(b.open(data.clone(), AppNonce::Random, b"aad".to_vec(), ct.clone())),
        "AppHandleForeign"
    );
    // nor may another core destroy it: the handle stays usable (the control: its own core's open above)
    assert_eq!(code(b.destroy(data.clone())), "AppHandleForeign");
    assert!(a
        .open(data.clone(), AppNonce::Random, b"aad".to_vec(), ct.clone())
        .is_ok());
    // a chain step may not rebuild a labelled key of any core; a plain step is fine
    assert_eq!(
        code(a.mac_derive(
            k.clone(),
            b"scaas/appb/v1/hint".to_vec(),
            AppKeyUsage::Derive
        )),
        "AppLabelRefused"
    );
    assert!(a
        .mac_derive(k.clone(), vec![1], AppKeyUsage::Derive)
        .is_ok());
    // seal_key / open_key keep the usage
    let kw = a.random_key(&seed, AppKeyUsage::KeyWrap).unwrap();
    let wire = a.seal_key(kw.clone(), data.clone(), b"w".to_vec()).unwrap();
    let back = a
        .open_key(kw.clone(), wire.clone(), AppKeyUsage::Data, b"w".to_vec())
        .unwrap();
    assert!(a.same_key(back, data.clone()).unwrap());
    assert_eq!(
        code(a.open_key(kw, wire, AppKeyUsage::Derive, b"w".to_vec())),
        "Aead"
    );
    // destroy, then the seed's lock revokes the rest
    a.destroy(k.clone()).unwrap();
    assert_eq!(
        code(a.mac_derive(k, vec![1], AppKeyUsage::Derive)),
        "KeyRevoked"
    );
    s.vault().lock(seed.clone()).await;
    assert!(matches!(
        code(a.open(data, AppNonce::Random, b"aad".to_vec(), ct)),
        "KeyRevoked" | "WalletLocked"
    ));
    drop(b);
    // the control: once a core is gone, its prefixes are free again
    drop(a);
    assert!(AppCore::new(s.clone(), desc(None, &["scaas/appa/"])).is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn kem_wrap_and_app_root() {
    let (s, seed) = sdk().await;
    let a = AppCore::new(s.clone(), desc(Some(APP_ID), &["scaas/appc/v1/"])).unwrap();
    let w = Wallet::from_mnemonic(REPO, "").unwrap();
    let kem_pk = w.ua_key(0x0131, 0, 0).unwrap().kem_key(0).unwrap().kem_pk();
    let k = a.random_key(&seed, AppKeyUsage::Derive).unwrap();
    let label = b"scaas/appc/v1/wrap".to_vec();
    let wrap = a
        .kem_wrap_to_key(kem_pk, k.clone(), label.clone(), b"ctx".to_vec())
        .unwrap();
    let back = a
        .kem_unwrap(
            ua(&seed, 0x0131),
            0,
            wrap.clone(),
            label.clone(),
            b"ctx".to_vec(),
            AppKeyUsage::Derive,
        )
        .unwrap();
    assert!(a.same_key(back, k).unwrap());
    assert_eq!(
        code(a.kem_unwrap(
            ua(&seed, 0x0131),
            0,
            wrap,
            label,
            b"other".to_vec(),
            AppKeyUsage::Derive
        )),
        "Aead"
    );
    let r1 = a.app_root_key(ua(&seed, 0x0108)).unwrap();
    let r2 = a.app_root_key(ua(&seed, 0x0108)).unwrap();
    let r3 = a.app_root_key(ua(&seed, 0x0101)).unwrap();
    assert!(a.same_key(r1.clone(), r2).unwrap());
    assert!(!a.same_key(r1, r3).unwrap());
    let none = AppCore::new(s.clone(), desc(None, &["scaas/appd/v1/"])).unwrap();
    assert_eq!(code(none.app_root_key(ua(&seed, 0x0108))), "Argument");
}

fn record(domain: serde_json::Value) -> String {
    let mut fields = vec![
        json!({"name": "name", "type": "string"}),
        json!({"name": "version", "type": "string"}),
    ];
    for (k, t) in [
        ("chainId", "uint256"),
        ("verifyingContract", "address"),
        ("salt", "bytes32"),
    ] {
        if domain.get(k).is_some() {
            fields.push(json!({"name": k, "type": t}));
        }
    }
    json!({
        "types": {"EIP712Domain": fields, "Note": [{"name": "id", "type": "bytes32"}, {"name": "body", "type": "string"}]},
        "primaryType": "Note",
        "domain": domain,
        "message": {"id": format!("0x{}", "11".repeat(32)), "body": "hello"},
    })
    .to_string()
}

/// T26 B-17: `read_app` is a read that feeds a decryption by default (a list of discovered nodes only: `NoTrustedEndpoint`,
/// nothing asked); `read_app_plain` the plain read (the control: answered from that list).
#[tokio::test(flavor = "multi_thread")]
async fn read_app_feeds_decryption_by_default() {
    let (s, _seed, chain) = on_fake(None, scaas_rpc::Class::Discovered).await;
    let a = AppCore::new(s, desc(Some(APP_ID), &["scaas/rdap/v1/"])).unwrap();
    let entry =
        json!({"type": "function", "name": "generation", "stateMutability": "view", "inputs": [],
        "outputs": [{"name": "g", "type": "uint256"}]})
        .to_string();
    let read = |plain: bool| {
        let (a, entry) = (a.clone(), entry.clone());
        async move {
            let (c, k) = ("local".to_string(), APP_CONTRACT.to_string());
            if plain {
                a.read_app_plain(c, k, entry, "{}".into()).await
            } else {
                a.read_app(c, k, entry, "{}".into()).await
            }
        }
    };
    assert_eq!(code(read(false).await), "NoTrustedEndpoint");
    assert!(!chain
        .lock()
        .unwrap()
        .requests
        .iter()
        .any(|r| r.contains(&sel("generation()")[2..]) && r.contains("eth_call")));
    assert_eq!(read(true).await.unwrap(), r#"{"g":"1"}"#);
}

/// Spec 2026-11-21-avax-polkadot-arweave §5.5 (C4; pqchat-core's `chainstore` entry): `code_hash_app` is the keccak-256 of the
/// contract's code at the chain profile's final block (`eth_getCode`), a read that feeds a decryption (a list of discovered nodes only:
/// `NoTrustedEndpoint`, nothing asked); an address without code answers the empty code's hash; `agreed` is the agreed read's own
/// check (`Argument` on a one-endpoint list, the control answering).
#[tokio::test(flavor = "multi_thread")]
async fn code_hash_app_is_a_trusted_code_read() {
    let hash = |a: Arc<AppCore>, k: &str, agreed: bool| {
        let k = k.to_string();
        async move { a.code_hash_app("local".into(), k, agreed).await }
    };
    let (s, _seed, chain) = on_fake(None, scaas_rpc::Class::Discovered).await;
    let a = AppCore::new(s, desc(Some(APP_ID), &["scaas/code/v1/"])).unwrap();
    assert_eq!(
        code(hash(a, APP_CONTRACT, false).await),
        "NoTrustedEndpoint"
    );
    assert!(!chain
        .lock()
        .unwrap()
        .requests
        .iter()
        .any(|r| r.contains("eth_getCode")));
    let (s, _seed, chain) = on_fake(None, scaas_rpc::Class::Named).await;
    let a = AppCore::new(s, desc(Some(APP_ID), &["scaas/code/v1/"])).unwrap();
    let runtime = [0x60u8, 0x80, 0x60, 0x40, 0x52];
    chain.lock().unwrap().code.insert(
        APP_CONTRACT.into(),
        format!("0x{}", alloy::hex::encode(runtime)),
    );
    assert_eq!(
        hash(a.clone(), APP_CONTRACT, false).await.unwrap(),
        keccak_hex(&runtime)
    );
    assert_eq!(
        hash(
            a.clone(),
            "0x00000000000000000000000000000000000000bb",
            false
        )
        .await
        .unwrap(),
        keccak_hex(&[])
    );
    assert_eq!(code(hash(a.clone(), APP_CONTRACT, true).await), "Argument");
    // C4's final block (review B-1): with the head past it, the code is read at the final block's hash, never the head's
    let blocks = |ch: &Fake| -> Vec<String> {
        let ch = ch.lock().unwrap();
        ch.requests
            .iter()
            .flat_map(
                |r| match serde_json::from_str::<serde_json::Value>(r).unwrap() {
                    serde_json::Value::Array(v) => v,
                    v => vec![v],
                },
            )
            .filter(|r| r["method"] == "eth_getCode")
            .map(|r| {
                let b = &r["params"][1];
                b["blockHash"].as_str().or(b.as_str()).unwrap().to_string()
            })
            .collect()
    };
    let fin = {
        let mut ch = chain.lock().unwrap();
        ch.head = ch.finalized + 4;
        ch.requests.clear();
        ch.finalized
    };
    hash(a.clone(), APP_CONTRACT, false).await.unwrap();
    assert_eq!(
        blocks(&chain),
        [fake_chain::hash_of(fin)],
        "the final block's hash"
    );
    // review B-2: code above an app read's bound (1 MiB) is refused, not hashed; the control at the bound answers
    let big = |n: usize| format!("0x{}", "60".repeat(n));
    chain
        .lock()
        .unwrap()
        .code
        .insert(APP_CONTRACT.into(), big((1 << 20) + 1));
    assert_eq!(code(hash(a.clone(), APP_CONTRACT, false).await), "Argument");
    chain
        .lock()
        .unwrap()
        .code
        .insert(APP_CONTRACT.into(), big(1 << 20));
    assert_eq!(
        hash(a.clone(), APP_CONTRACT, false).await.unwrap(),
        keccak_hex(&vec![0x60; 1 << 20])
    );
    // the chain profile's pair, the one its endpoints are checked against (CLI-RPC-0003); no such chain profile: `ChainUnknown`
    let uid = fake_chain::uid_of(&chain.lock().unwrap().genesis);
    assert_eq!(a.chain_pair("local").unwrap(), (CHAIN_ID, uid));
    assert_eq!(code(a.chain_pair("nowhere")), "ChainUnknown");
}

/// T26 A-5: an app record is prepared (its review and digest, nothing signed) and signed apart; the review is the SDK's from
/// the parsed typed data, so a typed-data text holding `message` twice shows the value that is signed.
#[tokio::test(flavor = "multi_thread")]
async fn app_record_reviewed_before_signed() {
    let (s, seed) = sdk().await;
    let a = AppCore::new(s.clone(), desc(Some(APP_ID), &["scaas/appr/v1/"])).unwrap();
    let key = ua(&seed, 0x0108);
    let pa = record(json!({"name": "My App", "version": "1", "salt": APP_ID}));
    // control: the review before the signature, the signature over the reviewed digest
    let p = a
        .prepare_app_record(key.clone(), AppPath::Portable, pa.clone())
        .await
        .unwrap();
    let body = |r: &[scaas_sdk::op::ReviewField]| {
        r.iter()
            .find(|f| f.name == "message.body")
            .map(|f| f.value.clone())
    };
    assert_eq!(body(&p.review).as_deref(), Some("hello"));
    let digest = p.digest.clone();
    let signed = p.sign().await.unwrap();
    assert_eq!(signed.digest, digest);
    // a second `message` key before the real one: the review shows the one signed, never the first text
    let dup = pa.replacen(
        "\"message\":",
        "\"message\":{\"id\":\"0x2222222222222222222222222222222222222222222222222222222222222222\",\"body\":\"shown?\"},\"message\":",
        1,
    );
    assert_ne!(dup, pa);
    if let Ok(q) = a
        .prepare_app_record(key.clone(), AppPath::Portable, dup)
        .await
    {
        let shown = body(&q.review);
        let d = q.digest.clone();
        let s2 = q.sign().await.unwrap();
        assert_eq!(s2.digest, d);
        // the parsed record is the one reviewed and the one signed
        assert_eq!(shown.as_deref(), Some("hello"));
        assert_eq!(d, digest);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn app_records_both_paths() {
    let (s, seed) = sdk().await;
    let a = AppCore::new(s.clone(), desc(Some(APP_ID), &["scaas/appe/v1/"])).unwrap();
    let key = ua(&seed, 0x0108);
    let w = Wallet::from_mnemonic(REPO, "").unwrap();
    let scaas_ua::wallet::KeyRef::Ua { key_data, .. } = w.ua_key(0x0108, 0, 0).unwrap().key_ref()
    else {
        panic!()
    };
    // path A: the control signed, reviewed and verified
    let pa = record(json!({"name": "My App", "version": "1", "salt": APP_ID}));
    let signed = a
        .sign_app_record(key.clone(), AppPath::Portable, pa.clone())
        .await
        .unwrap();
    let f = |n: &str| {
        signed
            .review
            .iter()
            .find(|r| r.name == n)
            .map(|r| r.value.clone())
    };
    assert_eq!(f("domain.name").as_deref(), Some("My App"));
    assert_eq!(f("domain.salt").as_deref(), Some(APP_ID));
    assert_eq!(f("message.body").as_deref(), Some("hello"));
    assert!(a
        .verify_app_record_key(
            0x0108,
            key_data.clone(),
            AppPath::Portable,
            None,
            pa,
            signed.signature
        )
        .unwrap());
    // path A refusals
    let other_salt =
        record(json!({"name": "My App", "version": "1", "salt": format!("0x{}", "5b".repeat(32))}));
    assert_eq!(
        code(
            a.sign_app_record(key.clone(), AppPath::Portable, other_salt)
                .await
        ),
        "AppSaltMismatch"
    );
    let scaas = record(json!({"name": "SCaaS UARegistry", "version": "1", "salt": APP_ID}));
    assert_eq!(
        code(
            a.sign_app_record(key.clone(), AppPath::Portable, scaas)
                .await
        ),
        "AppDomainRefused"
    );
    let none = AppCore::new(s.clone(), desc(None, &["scaas/appf/v1/"])).unwrap();
    let pa2 = record(json!({"name": "My App", "version": "1", "salt": APP_ID}));
    assert_eq!(
        code(
            none.sign_app_record(key.clone(), AppPath::Portable, pa2)
                .await
        ),
        "Argument"
    );
    // path B: the control (the app's contract, the chain profile's chain), then each refusal
    let b = |chain_id: u64, contract: &str| {
        record(
            json!({"name": "My App", "version": "1", "chainId": chain_id.to_string(), "verifyingContract": contract}),
        )
    };
    let cb = AppPath::ChainBound {
        chain: "local".into(),
        purpose: None,
    };
    let signed = a
        .sign_app_record(key.clone(), cb.clone(), b(CHAIN_ID, APP_CONTRACT))
        .await
        .unwrap();
    assert!(a
        .verify_app_record_key(
            0x0108,
            key_data,
            cb.clone(),
            None,
            b(CHAIN_ID, APP_CONTRACT),
            signed.signature
        )
        .unwrap());
    assert_eq!(
        code(
            a.sign_app_record(key.clone(), cb.clone(), b(1, APP_CONTRACT))
                .await
        ),
        "AppDomainRefused"
    );
    assert_eq!(
        code(
            a.sign_app_record(key.clone(), cb.clone(), b(CHAIN_ID, REGISTRY))
                .await
        ),
        "AppDomainRefused"
    );
    assert_eq!(
        code(
            a.sign_app_record(key.clone(), cb.clone(), b(CHAIN_ID, TOKEN))
                .await
        ),
        "AppDomainRefused"
    );
    let scaas_purpose = format!(
        "0x{}",
        hexs(&scaas_ua::keccak256(b"scaas.ua.purpose.metatx.v1"))
    );
    let p = AppPath::ChainBound {
        chain: "local".into(),
        purpose: Some(scaas_purpose),
    };
    assert_eq!(
        code(a.sign_app_record(key, p, b(CHAIN_ID, APP_CONTRACT)).await),
        "AppPurposeRefused"
    );
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The app cores and the Matrix SDK's crates (by the start of a name) that the text of a `Cargo.lock` names.
fn app_cores_named(lock: &str) -> Vec<&str> {
    lock.lines()
        .filter_map(|l| l.strip_prefix("name = \""))
        .map(|l| l.trim_end_matches('"'))
        .filter(|n| APP_CORES.iter().any(|bad| n.starts_with(bad)))
        .collect()
}

const APP_CORES: &[&str] = &[
    "pqchat-core",
    "pqvault-core",
    "matrix-sdk",
    "app-core-rust",
    "app-matrix",
];

/// Spec §12.1: the SDK depends on no app core and on no Matrix SDK (its lock file names none; the control: it names scaas-ua).
/// With both anonymity pools built in (Zether: ZAP-0096; PQZ: PQP-0138): the lock holds every feature's crates, the pools' too.
#[test]
fn no_app_core_below_the_sdk() {
    let lock =
        std::fs::read_to_string(format!("{}/Cargo.lock", env!("CARGO_MANIFEST_DIR"))).unwrap();
    for c in ["scaas-ua", "zether-pool", "pqz-ffi"] {
        assert!(lock.contains(&format!("name = \"{c}\"\n")), "{c}");
    }
    assert_eq!(app_cores_named(&lock), Vec::<&str>::new());
    // a positive control per name: the lock with one such package added. The names again, not `APP_CORES`: one dropped there is
    // not seen here
    let mut unseen = Vec::new();
    for f in [
        "pqchat-core",
        "pqvault-core",
        "matrix-sdk",
        "app-core-rust",
        "app-matrix",
    ] {
        let added = format!("{lock}\n[[package]]\nname = \"{f}\"\nversion = \"0.1.0\"\n");
        if app_cores_named(&added) != [f] {
            unseen.push(f);
        }
    }
    assert!(unseen.is_empty(), "not seen: {unseen:?}");
}

// --- part 4b on the fake chain (tests/common/fake_chain.rs): the KEM wrap to a UA, record verification, the factory-class
// domain check, prepare_app_call ---

#[path = "common/fake_chain.rs"]
mod fake_chain;

use fake_chain::{fake, keccak_hex, serve, Fake};
use scaas_sdk::app_core::{AppInnerSig, AppMemberSig, AppUaSig};
use scaas_ua::wallet::Network;

const FACTORY: &str = "0x5ca00000000000000000000000000000000000f1";

fn w(n: u64) -> String {
    format!("{n:064x}")
}
fn pad(b: &[u8]) -> String {
    let mut s = hexs(b);
    while !s.len().is_multiple_of(64) {
        s.push('0');
    }
    s
}
fn sel(sig: &str) -> String {
    keccak_hex(sig.as_bytes())[..10].to_string()
}
/// The fake contract `to` answers `sig(arg…)` (calldata prefix) with `out` (hex without `0x`).
fn answer(c: &Fake, to: &str, sig: &str, arg: &[u8], out: String) {
    let mut c = c.lock().unwrap();
    let prefix = format!("{}{}", sel(sig), hexs(arg));
    c.answers.retain(|(t, d, _)| !(t == to && *d == prefix));
    c.answers.push((to.into(), prefix, format!("0x{out}")));
}
fn word32(n: u64) -> Vec<u8> {
    let mut v = [0u8; 32];
    v[24..].copy_from_slice(&n.to_be_bytes());
    v.to_vec()
}

async fn on_fake(factory: Option<&str>, class: scaas_rpc::Class) -> (Arc<Sdk>, String, Fake) {
    on_fake_gas(factory, class, Default::default(), None).await
}

/// [`on_fake`] with the chain profile's measured gas rows `gas` and its per-transaction cap `tx_gas_cap`.
async fn on_fake_gas(
    factory: Option<&str>,
    class: scaas_rpc::Class,
    gas: scaas_sdk::GasRows,
    tx_gas_cap: Option<u64>,
) -> (Arc<Sdk>, String, Fake) {
    on_fake_tables(factory, class, gas, tx_gas_cap, vec![], Limits::default()).await
}

/// [`on_fake_gas`] with the module tables `tables`, each opted in by the chain profile.
async fn on_fake_tables(
    factory: Option<&str>,
    class: scaas_rpc::Class,
    gas: scaas_sdk::GasRows,
    tx_gas_cap: Option<u64>,
    tables: Vec<scaas_sdk::GasTable>,
    limits: Limits,
) -> (Arc<Sdk>, String, Fake) {
    on_fake_l1(factory, class, gas, tx_gas_cap, tables, limits, None).await
}

/// [`on_fake_tables`] on a chain whose L1 cost is `l1`'s.
#[allow(clippy::too_many_arguments)]
async fn on_fake_l1(
    factory: Option<&str>,
    class: scaas_rpc::Class,
    gas: scaas_sdk::GasRows,
    tx_gas_cap: Option<u64>,
    tables: Vec<scaas_sdk::GasTable>,
    limits: Limits,
    l1: Option<scaas_sdk::L1Fee>,
) -> (Arc<Sdk>, String, Fake) {
    let chain = fake();
    let url = serve(chain.clone()).await;
    let mut p = chain_profile();
    p.chain_uid = fake_chain::uid_of(&chain.lock().unwrap().genesis); // the derived word (NET-ALL-0022)
    p.rpc[0].url = url;
    p.rpc[0].class = class;
    p.factory = factory.map(Into::into);
    p.gas = gas;
    p.l1_fee = l1;
    p.tx_gas_cap = tx_gas_cap;
    p.gas_opt_in = tables.iter().map(|t| t.name.clone()).collect();
    let s = Sdk::open(SdkConfig {
        chain_profiles: vec![p],
        store: MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits,
        clock: None,
        gas_tables: tables,
    })
    .await
    .unwrap();
    let seed = s
        .vault()
        .import_words(ImportWords {
            label: "main".into(),
            words: sec(REPO),
            vault_passphrase: sec(PASS),
        })
        .await
        .unwrap()
        .id;
    (s, seed, chain)
}

/// `kemKeyAt(ua, v)`: `(KemKey(scheme, mlkemEk, x25519), bytes sig)` of the KEM key `scheme ‖ ek ‖ x`.
fn kem_answer(c: &Fake, ua: &[u8; 32], v: u64, scheme: u64, ek: &[u8], x: &[u8]) {
    let sig_at = 0x40 + 0x60 + 0x20 + pad(ek).len() as u64 / 2;
    let out = format!(
        "{}{}{}{}{}{}{}{}",
        w(0x40),
        w(sig_at),
        w(scheme),
        w(0x60),
        hexs(x),
        w(ek.len() as u64),
        pad(ek),
        w(0)
    );
    answer(
        c,
        REGISTRY,
        "kemKeyAt(bytes32,uint64)",
        &[ua.to_vec(), word32(v)].concat(),
        out,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn kem_wrap_to_a_ua_reads_its_key_at_the_final_block() {
    let (s, seed, chain) = on_fake(None, scaas_rpc::Class::Named).await;
    let a = AppCore::new(s.clone(), desc(Some(APP_ID), &["scaas/kwua/v1/"])).unwrap();
    let w0 = Wallet::from_mnemonic(REPO, "").unwrap();
    let uk = w0.ua_key(0x0131, 0, 0).unwrap();
    let id = uk.ua().unwrap();
    let pk = uk.kem_key(1).unwrap().kem_pk();
    let (ek, x) = (&pk[1..1 + 1568], &pk[1 + 1568..]);
    kem_answer(&chain, &id, 1, 1, ek, x);
    let label = b"scaas/kwua/v1/wrap".to_vec();
    let k = a.random_key(&seed, AppKeyUsage::Data).unwrap();
    let wrap = |v: u64, l: Vec<u8>| {
        let (a, k) = (a.clone(), k.clone());
        async move {
            a.kem_wrap(
                "local".into(),
                format!("0x{}", hexs(&id)),
                v,
                k,
                l,
                b"ctx".to_vec(),
            )
            .await
        }
    };
    // the control: the account unwraps it at that version
    let wr = wrap(1, label.clone()).await.unwrap();
    let back = a
        .kem_unwrap(
            ua(&seed, 0x0131),
            1,
            wr,
            label.clone(),
            b"ctx".to_vec(),
            AppKeyUsage::Data,
        )
        .unwrap();
    assert!(a.same_key(back, k.clone()).unwrap());
    // the read: by block hash, canonical, at the final block
    let reqs = chain.lock().unwrap().requests.clone();
    let r = reqs
        .iter()
        .find(|r| r.contains(&sel("kemKeyAt(bytes32,uint64)")[2..]))
        .unwrap();
    assert!(
        r.contains("blockHash") && r.contains("requireCanonical"),
        "{r}"
    );
    // one change at a time: no key at that version (scheme 0), another scheme, a short key, a label outside the prefixes
    kem_answer(&chain, &id, 1, 0, ek, x);
    assert_eq!(code(wrap(1, label.clone()).await), "KemCheck");
    kem_answer(&chain, &id, 1, 2, ek, x);
    assert_eq!(code(wrap(1, label.clone()).await), "KemCheck");
    kem_answer(&chain, &id, 1, 1, &ek[..1536], x);
    assert_eq!(code(wrap(1, label.clone()).await), "KemCheck");
    kem_answer(&chain, &id, 1, 1, ek, x);
    assert_eq!(
        code(wrap(1, b"scaas/other/v1/".to_vec()).await),
        "AppLabelRefused"
    );
    assert!(wrap(1, label.clone()).await.is_ok());
    // a list of discovered nodes only: never asked for a read that feeds a decryption (ARCH-POS-0015)
    let (s2, seed2, chain2) = on_fake(None, scaas_rpc::Class::Discovered).await;
    kem_answer(&chain2, &id, 1, 1, ek, x);
    let a2 = AppCore::new(s2, desc(Some(APP_ID), &["scaas/kwub/v1/"])).unwrap();
    let k2 = a2.random_key(&seed2, AppKeyUsage::Data).unwrap();
    let r2 = a2
        .kem_wrap(
            "local".into(),
            format!("0x{}", hexs(&id)),
            1,
            k2,
            b"scaas/kwub/v1/w".to_vec(),
            vec![],
        )
        .await;
    assert_eq!(code(r2), "NoTrustedEndpoint");
    assert!(!chain2
        .lock()
        .unwrap()
        .requests
        .iter()
        .any(|r| r.contains(&sel("kemKeyAt(bytes32,uint64)")[2..])));
}

/// `registrationOf(id)`: `(uint16 kind, bytes keyData, …)` (the rest unread here).
fn reg_answer(c: &Fake, id: &[u8; 32], kind: u16, kd: &[u8]) {
    let out = format!(
        "{}{}{}{}{}{}{}",
        w(u64::from(kind)),
        w(0xa0),
        w(0),
        w(0),
        w(0),
        w(kd.len() as u64),
        pad(kd)
    );
    answer(c, REGISTRY, "registrationOf(bytes32)", id, out);
}
fn state_answer(c: &Fake, id: &[u8; 32], enabled: u64, accepted: u64) {
    answer(
        c,
        REGISTRY,
        "msigStateOf(bytes32)",
        id,
        format!("{}{}{}", w(0), w(enabled), w(accepted)),
    );
}
fn app_sig(s: &scaas_ua::ua_portable::UASig) -> AppUaSig {
    AppUaSig {
        key_data: s.key_data.clone(),
        signature: s.signature.clone(),
        members: s
            .members
            .iter()
            .map(|m| AppMemberSig {
                index: m.index,
                members: m
                    .members
                    .iter()
                    .map(|x| AppInnerSig {
                        index: x.index,
                        sig: x.sig.clone(),
                    })
                    .collect(),
                sig: m.sig.clone(),
            })
            .collect(),
    }
}

/// `verify_app_record` against the registry's records (spec §12.2, review r2 R7): a derived key on both paths, a native key on
/// path B, an `msig` of a derived and a native member on both paths; each refusal one change at a time beside its control.
#[tokio::test(flavor = "multi_thread")]
async fn verify_app_record_reads_the_registry() {
    let (s, seed, chain) = on_fake(None, scaas_rpc::Class::Named).await;
    let a = AppCore::new(s.clone(), desc(Some(APP_ID), &["scaas/vfy/v1/"])).unwrap();
    let wl = Wallet::from_mnemonic(REPO, "").unwrap();
    let k1 = wl.ua_key(0x0108, 0, 0).unwrap();
    let scaas_ua::wallet::KeyRef::Ua { key_data: kd1, .. } = k1.key_ref() else {
        panic!()
    };
    let id1 = k1.ua().unwrap();
    let nat = wl.native_key(Network::Evm, 0, None).unwrap();
    let mut nid = [0u8; 32];
    nid[12..].copy_from_slice(
        &alloy::hex::decode(nat.address().unwrap().trim_start_matches("0x")).unwrap(),
    );
    answer(&chain, REGISTRY, "predecessor()", &[], w(0));
    let pa = record(json!({"name": "My App", "version": "1", "salt": APP_ID}));
    let cb = record(
        json!({"name": "My App", "version": "1", "chainId": CHAIN_ID.to_string(), "verifyingContract": APP_CONTRACT}),
    );
    let b = || AppPath::ChainBound {
        chain: "local".into(),
        purpose: None,
    };
    let hx = |b: &[u8; 32]| format!("0x{}", hexs(b));
    let verify = |ua: [u8; 32], p: AppPath, t: String, sig: AppUaSig| {
        let a = a.clone();
        async move {
            a.verify_app_record("local".into(), hx(&ua), p, t, sig)
                .await
                .unwrap()
        }
    };
    let signed = |p: AppPath, t: String, key: KeyRef| {
        let a = a.clone();
        async move {
            let s = a.sign_app_record(key, p, t).await.unwrap();
            AppUaSig {
                key_data: s.key_data,
                signature: s.signature,
                members: vec![],
            }
        }
    };

    // a derived key: unregistered first, then registered
    reg_answer(&chain, &id1, 0, &[]);
    let sa = signed(AppPath::Portable, pa.clone(), ua(&seed, 0x0108)).await;
    assert!(
        !verify(id1, AppPath::Portable, pa.clone(), sa.clone()).await,
        "unregistered"
    );
    reg_answer(&chain, &id1, 0x0108, &kd1);
    assert!(verify(id1, AppPath::Portable, pa.clone(), sa.clone()).await);
    let mut bad = sa.clone();
    bad.signature[5] ^= 1;
    assert!(
        !verify(id1, AppPath::Portable, pa.clone(), bad).await,
        "a changed signature"
    );
    let sb = signed(b(), cb.clone(), ua(&seed, 0x0108)).await;
    assert!(verify(id1, b(), cb.clone(), sb.clone()).await);
    assert!(
        !verify(id1, AppPath::Portable, pa.clone(), sb.clone()).await,
        "another path"
    );
    let other = AppPath::ChainBound {
        chain: "other".into(),
        purpose: None,
    };
    assert_eq!(
        code(
            a.verify_app_record("local".into(), hx(&id1), other, cb.clone(), sb)
                .await
        ),
        "Argument"
    );

    // a native key on path B
    let native = KeyRef::Native {
        seed: seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let sn = signed(b(), cb.clone(), native).await;
    assert!(verify(nid, b(), cb.clone(), sn.clone()).await);
    assert!(
        !verify(nid, AppPath::Portable, pa.clone(), sn.clone()).await,
        "no portable record"
    );
    // F2 (owner 2026-11-23): the domain comes from the line; a generation 1 naming a predecessor is no line (the read
    // fails, never a guessed domain); a generation 2 the registry's own at generation 2, which the signature (made at
    // generation 1) does not verify in
    answer(&chain, REGISTRY, "predecessor()", &[], w(1));
    assert_eq!(
        code(
            a.verify_app_record("local".into(), hx(&nid), b(), cb.clone(), sn.clone())
                .await
        ),
        "EndpointAllFailed",
        "a line that is not consecutive"
    );
    answer(&chain, REGISTRY, "generation()", &[], w(2));
    assert!(
        !verify(nid, b(), cb.clone(), sn).await,
        "generation 2's domain, not generation 1's"
    );
    answer(&chain, REGISTRY, "generation()", &[], w(1));
    answer(&chain, REGISTRY, "predecessor()", &[], w(0));

    // an msig {k1, native}, threshold 2, both slots accepted
    let mut m = vec![(0x0108u16, id1, 1u16), (1, nid, 1)];
    m.sort_by_key(|x| x.1);
    let kd = scaas_ua::encode_msig(2, &m);
    let ms = scaas_ua::derive_ua(0x0120, &kd, false).unwrap();
    reg_answer(&chain, &ms, 0x0120, &kd);
    state_answer(&chain, &ms, 0b11, 0b11);
    let (i1, i_n) = if m[0].1 == id1 { (0u16, 1u16) } else { (1, 0) };
    let mut slots = vec![
        (
            i1,
            scaas_ua::wallet::Slot::Member {
                index: i1,
                key: &k1,
            },
        ),
        (
            i_n,
            scaas_ua::wallet::Slot::Member {
                index: i_n,
                key: &nat,
            },
        ),
    ];
    slots.sort_by_key(|x| x.0);
    let slots: Vec<_> = slots.into_iter().map(|x| x.1).collect();
    let app_id: [u8; 32] = alloy::hex::decode(&APP_ID[2..])
        .unwrap()
        .try_into()
        .unwrap();
    let ptd = scaas_ua::wallet::TypedData::from_json(pa.as_bytes()).unwrap();
    let ma = scaas_ua::wallet::msig_sig_app(&kd, &|_, _| None, &|_| None, &app_id, &ptd, &slots)
        .unwrap();
    assert!(verify(ms, AppPath::Portable, pa.clone(), app_sig(&ma)).await);
    state_answer(&chain, &ms, 0b11, 1 << i1);
    assert!(
        !verify(ms, AppPath::Portable, pa.clone(), app_sig(&ma)).await,
        "a slot not accepted"
    );
    // CTR-UA-0074: at version 0 every slot is enabled (the registration's structure), whatever the enabled word says; a slot
    // disabled at a later version is refused there (below)
    state_answer(&chain, &ms, 1 << i1, 0b11);
    assert!(
        verify(ms, AppPath::Portable, pa.clone(), app_sig(&ma)).await,
        "version 0 reads no enabled word"
    );
    state_answer(&chain, &ms, 0b11, 0b11);
    reg_answer(&chain, &id1, 0, &[]);
    assert!(
        !verify(ms, AppPath::Portable, pa.clone(), app_sig(&ma)).await,
        "a member unregistered"
    );
    reg_answer(&chain, &id1, 0x0108, &kd1);
    // path B: k1 under `member`, the native member over UAAuth in the registry's domain
    let ctd = scaas_ua::wallet::TypedData::from_json(cb.as_bytes()).unwrap();
    let purpose = scaas_ua::ua_portable::app_purpose(&app_id).unwrap();
    let md = scaas_ua::member_digest(
        &ms,
        &scaas_ua::ua_message(0x0120, &purpose, &ctd.digest().unwrap()).unwrap(),
    );
    let member = scaas_ua::purpose_tag("member").unwrap();
    let reg: [u8; 20] = alloy::hex::decode(&REGISTRY[2..])
        .unwrap()
        .try_into()
        .unwrap();
    let dom = scaas_ua::Domain {
        generation: 1,
        chain_id: CHAIN_ID,
        registry: reg,
        chain_uid: alloy::hex::decode(&fake_chain::uid_of(&chain.lock().unwrap().genesis)[2..])
            .unwrap()
            .try_into()
            .unwrap(),
    };
    let mut mb = vec![
        AppMemberSig {
            index: i1,
            members: vec![],
            sig: scaas_ua::wallet::ua_sig(&k1, None, &member, &md)
                .unwrap()
                .signature,
        },
        AppMemberSig {
            index: i_n,
            members: vec![],
            sig: scaas_ua::wallet::ua_sig(&nat, Some(&dom), &member, &md)
                .unwrap()
                .signature,
        },
    ];
    mb.sort_by_key(|x| x.index);
    let mb = AppUaSig {
        members: mb,
        ..Default::default()
    };
    assert!(verify(ms, b(), cb.clone(), mb.clone()).await);
    assert!(
        !verify(ms, AppPath::Portable, pa.clone(), mb.clone()).await,
        "a path-B signature on path A"
    );
    let mut one = mb.clone();
    one.members.retain(|x| x.index == i1);
    assert!(
        !verify(ms, b(), cb.clone(), one).await,
        "below the threshold"
    );

    // CTR-UA-0074 (F-1b): ms updated twice on its registry, version 1 the same slots at threshold 1, version 2 (current) the native
    // slot disabled. A record kept at version 0 (no tag, both slots) verifies by the first structure; one at version 1 (k1 alone,
    // its tag) by `msigAt(ms, 1)`, read beside the records; a tag naming version 3 is refused
    let structure = |t: u64| {
        let items: String = m
            .iter()
            .map(|(k, id, wt)| format!("{}{}{}", w(u64::from(*k)), hexs(id), w(u64::from(*wt))))
            .collect();
        format!("{}{}{}{}", w(t), w(0x40), w(m.len() as u64), items)
    };
    answer(
        &chain,
        REGISTRY,
        "msigOf(bytes32)",
        &ms,
        format!("{}{}", w(0x20), structure(1)),
    );
    answer(
        &chain,
        REGISTRY,
        "msigStateOf(bytes32)",
        &ms,
        format!("{}{}{}", w(2), w(1 << i1), w(0b11)),
    );
    answer(
        &chain,
        REGISTRY,
        "msigAt(bytes32,uint64)",
        &[&ms[..], &word32(1)].concat(),
        format!("{}{}{}", w(0x40), w(0b11), structure(1)),
    );
    assert!(
        verify(ms, AppPath::Portable, pa.clone(), app_sig(&ma)).await,
        "a single record alone (no chain) kept at version 0: the first structure, the native slot disabled since"
    );
    let v1 = scaas_ua::encode_msig(1, &m);
    let at1 = |id: [u8; 32], _: Option<u64>| (id == ms).then(|| (v1.clone(), [0xff; 32], 1));
    let k1_slot = [scaas_ua::wallet::Slot::Member {
        index: i1,
        key: &k1,
    }];
    let m1 = scaas_ua::wallet::msig_sig_app(&kd, &at1, &|_| None, &app_id, &ptd, &k1_slot).unwrap();
    assert_eq!(m1.signature, 1u64.to_be_bytes(), "the tag of version 1");
    assert!(
        verify(ms, AppPath::Portable, pa.clone(), app_sig(&m1)).await,
        "kept at version 1: msigAt(ms, 1)"
    );
    // C-3, R-2 (CTR-UA-0074 step 6): along one chain the record at version 0 after the one at version 1 is refused, though each
    // verifies alone; the versions as the tags name them, the order kept by `msig_versions_up` (pqchat-core's walk, pqvault-core)
    let named = |s: &scaas_ua::ua_portable::UASig| {
        vec![scaas_sdk::app_core::MsigVersion {
            msig: hx(&ms),
            version: scaas_ua::ua_portable::tag_version(&s.signature).unwrap(),
        }]
    };
    let mut seen = std::collections::BTreeMap::new();
    assert!(scaas_sdk::app_core::msig_versions_up(
        &mut seen,
        &named(&ma)
    ));
    assert!(scaas_sdk::app_core::msig_versions_up(
        &mut seen,
        &named(&m1)
    ));
    assert!(
        !scaas_sdk::app_core::msig_versions_up(&mut seen, &named(&ma)),
        "along a chain: version 0 after version 1 refused"
    );
    assert_eq!(seen[&hx(&ms)], 1, "a refusal leaves the versions seen");
    let mut m3 = app_sig(&m1);
    m3.signature = 3u64.to_be_bytes().to_vec();
    assert!(
        !verify(ms, AppPath::Portable, pa.clone(), m3).await,
        "a version never stored"
    );
    // the native slot alone: enabled at version 1, disabled at version 2 (the current one)
    let mut native_only = app_sig(&ma);
    native_only.members.retain(|x| x.index == i_n);
    for (v, ok) in [(1u64, true), (2, false)] {
        native_only.signature = v.to_be_bytes().to_vec();
        assert_eq!(
            verify(ms, AppPath::Portable, pa.clone(), native_only.clone()).await,
            ok,
            "the native slot at version {v}"
        );
    }
}

/// Spec §12.4: a chain-bound domain's `verifyingContract` made by the chain profile's factory is refused unless of the scope's class
/// (the factory's `infoOf` record); a contract the factory did not make (class 0) passes.
#[tokio::test(flavor = "multi_thread")]
async fn factory_instance_of_another_class_refused() {
    let (s, seed, chain) = on_fake(Some(FACTORY), scaas_rpc::Class::Named).await;
    let mut d = desc(Some(APP_ID), &["scaas/fcls/v1/"]);
    d.class = Some(7);
    let a = AppCore::new(s.clone(), d).unwrap();
    let none = AppCore::new(s.clone(), desc(Some(APP_ID), &["scaas/fclt/v1/"])).unwrap();
    let cb = record(
        json!({"name": "My App", "version": "1", "chainId": CHAIN_ID.to_string(), "verifyingContract": APP_CONTRACT}),
    );
    let mut c = [0u8; 32];
    c[12..].copy_from_slice(&alloy::hex::decode(&APP_CONTRACT[2..]).unwrap());
    let info = |class: u64| {
        format!(
            "{}{}{}{}{}{}{}",
            hexs(&c),
            w(9),
            w(class),
            w(1),
            w(1),
            w(1),
            w(1)
        )
    };
    let p = || AppPath::ChainBound {
        chain: "local".into(),
        purpose: None,
    };
    let sign = |core: &Arc<AppCore>| {
        let core = core.clone();
        let key = ua(&seed, 0x0108);
        let cb = cb.clone();
        async move { code(core.sign_app_record(key, p(), cb).await) }
    };
    answer(&chain, FACTORY, "infoOf(address)", &c, info(7));
    assert_eq!(sign(&a).await, "Ok");
    assert_eq!(sign(&none).await, "AppDomainRefused", "a scope of no class");
    answer(&chain, FACTORY, "infoOf(address)", &c, info(3));
    assert_eq!(sign(&a).await, "AppDomainRefused");
    answer(&chain, FACTORY, "infoOf(address)", &c, info(0));
    assert_eq!(sign(&a).await, "Ok");
    assert_eq!(sign(&none).await, "Ok");
    // T26 A-10: the class is read at the chain profile's final block, never the head: a head answering another class is not read
    answer(&chain, FACTORY, "infoOf(address)", &c, info(7));
    {
        let mut ch = chain.lock().unwrap();
        ch.head = ch.finalized + 4;
        let prefix = format!("{}{}", sel("infoOf(address)"), hexs(&c));
        ch.head_answers
            .push((FACTORY.into(), prefix, format!("0x{}", info(3))));
    }
    assert_eq!(sign(&a).await, "Ok");
}

alloy::sol! {
    struct TInner { uint16 index; bytes sig; }
    struct TMember { uint16 index; TInner[] members; bytes sig; }
    struct TUaSig { bytes keyData; bytes signature; TMember[] members; }
    function putNote(bytes32 id, TUaSig sig, uint64[] tags);
}

/// `prepare_app_call` (spec §12.2): the calldata of the named entry and arguments (a signed record as its `UASig` fields),
/// quoted for the payer and reviewed; each refusal one change at a time.
#[tokio::test(flavor = "multi_thread")]
async fn prepare_app_call_builds_named_calldata() {
    use alloy::sol_types::SolCall;
    let (s, seed, chain) = on_fake(Some(FACTORY), scaas_rpc::Class::Named).await;
    let mut d = desc(Some(APP_ID), &["scaas/call/v1/"]);
    d.class = Some(7);
    let a = AppCore::new(s.clone(), d).unwrap();
    let mut c = [0u8; 32];
    c[12..].copy_from_slice(&alloy::hex::decode(&APP_CONTRACT[2..]).unwrap());
    let info = |class: u64| {
        format!(
            "{}{}{}{}{}{}{}",
            hexs(&c),
            w(9),
            w(class),
            w(1),
            w(1),
            w(1),
            w(1)
        )
    };
    answer(&chain, FACTORY, "infoOf(address)", &c, info(7));
    let payer = KeyRef::Native {
        seed: seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let inner = json!([{"name": "index", "type": "uint16"}, {"name": "sig", "type": "bytes"}]);
    let member = json!([{"name": "index", "type": "uint16"},
        {"name": "members", "type": "tuple[]", "components": inner}, {"name": "sig", "type": "bytes"}]);
    let entry = json!({"type": "function", "name": "putNote", "stateMutability": "nonpayable", "outputs": [], "inputs": [
        {"name": "id", "type": "bytes32"},
        {"name": "sig", "type": "tuple", "components": [{"name": "keyData", "type": "bytes"},
            {"name": "signature", "type": "bytes"}, {"name": "members", "type": "tuple[]", "components": member}]},
        {"name": "tags", "type": "uint64[]"}]})
    .to_string();
    let entry = entry.as_str();
    let id = format!("0x{}", "11".repeat(32));
    let args = json!({"id": id, "sig": {"keyData": "0x", "signature": "0xabcd",
        "members": [{"index": 1, "members": [{"index": 0, "sig": "0x01"}], "sig": "0x"}]}, "tags": [1, "2"]});
    let call = |contract: &str, args: serde_json::Value| {
        let (a, p, contract) = (a.clone(), payer.clone(), contract.to_string());
        async move {
            a.prepare_app_call(
                "local".into(),
                contract,
                entry.into(),
                args.to_string(),
                p,
                None,
            )
            .await
        }
    };
    let got = call(APP_CONTRACT, args.clone()).await.unwrap();
    let want = putNoteCall {
        id: alloy::primitives::B256::repeat_byte(0x11),
        sig: TUaSig {
            keyData: vec![].into(),
            signature: vec![0xab, 0xcd].into(),
            members: vec![TMember {
                index: 1,
                members: vec![TInner {
                    index: 0,
                    sig: vec![1].into(),
                }],
                sig: vec![].into(),
            }],
        },
        tags: vec![1, 2],
    }
    .abi_encode();
    assert_eq!(got.quote.data, format!("0x{}", hexs(&want)));
    assert_eq!(got.quote.value, "0");
    assert_eq!(got.quote.to, APP_CONTRACT);
    let field = |n: &str| {
        got.review
            .iter()
            .find(|f| f.name == n)
            .map(|f| f.value.clone())
    };
    assert_eq!(field("args.sig.signature").as_deref(), Some("0xabcd"));
    assert_eq!(field("args.id").as_deref(), Some(id.as_str()));
    assert!(field("entry").unwrap().starts_with("putNote(bytes32,"));
    // one change at a time
    assert_eq!(
        code(call(TOKEN, args.clone()).await),
        "AppDomainRefused",
        "a listed token"
    );
    assert_eq!(
        code(call(REGISTRY, args.clone()).await),
        "AppDomainRefused",
        "the registry"
    );
    answer(&chain, FACTORY, "infoOf(address)", &c, info(3));
    assert_eq!(
        code(call(APP_CONTRACT, args.clone()).await),
        "AppDomainRefused",
        "another class"
    );
    answer(&chain, FACTORY, "infoOf(address)", &c, info(7));
    let mut missing = args.clone();
    missing.as_object_mut().unwrap().remove("tags");
    assert_eq!(
        code(call(APP_CONTRACT, missing).await),
        "Argument",
        "a name missing"
    );
    let mut extra = args.clone();
    extra["more"] = json!("1");
    assert_eq!(
        code(call(APP_CONTRACT, extra).await),
        "Argument",
        "a name not the entry's"
    );
    let mut wrong = args.clone();
    wrong["id"] = json!("0x11");
    assert_eq!(
        code(call(APP_CONTRACT, wrong).await),
        "Argument",
        "a value not of its type"
    );
    let mut inner = args.clone();
    inner["sig"].as_object_mut().unwrap().remove("keyData");
    assert_eq!(
        code(call(APP_CONTRACT, inner).await),
        "Argument",
        "a tuple without a component"
    );
    assert!(call(APP_CONTRACT, args).await.is_ok());
}

/// CLI-SDK-0036: `quote_app_call` quotes a call of the app's contract before its record is signed, from the gas rows alone: the
/// rows `(entry, "app_<class>", signer kind, not fresh)` (the contract's factory class, 7 here: wave-2 review B-3) and the transaction row of the chain profile give the figure (no simulation:
/// the fake chain's estimate is never asked, so a call that would revert still quotes); without the entry's row the call is
/// unquoted (`quote` none), its review still built; the contract checks of `prepare_app_call` hold (a listed token refused).
#[tokio::test(flavor = "multi_thread")]
async fn quote_app_call_reads_the_gas_rows_before_the_signature() {
    let base = |entry: &str, gas: u64| scaas_sdk::GasBase {
        variant: None,
        per_item_also: None,
        entry: entry.into(),
        kind: "app_7".into(),
        fresh: false,
        gas,
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        regular: None,
    };
    let tx = scaas_sdk::GasBase {
        variant: None,
        entry: "transaction".into(),
        kind: "evm".into(),
        per_byte: Some(scaas_sdk::GasPerByte {
            input: "calldata".into(),
            gas: 64,
            regular: None,
            measured_max: None,
        }),
        ..base("transaction", 21_000)
    };
    let verify = scaas_sdk::GasVerify {
        signer: 0x0132,
        gas: 300_000,
        sig_bytes: 1000,
        margin: 0,
        per_item: None,
        line: Default::default(),
    };
    let rows = scaas_sdk::GasRows {
        base: vec![base("putNote", 500_000), tx],
        verify: vec![verify],
    };
    let (s, seed, chain) = on_fake_gas(Some(FACTORY), scaas_rpc::Class::Named, rows, None).await;
    let mut d = desc(Some(APP_ID), &["scaas/quote/v1/"]);
    d.class = Some(7);
    let a = AppCore::new(s.clone(), d).unwrap();
    let mut c = [0u8; 32];
    c[12..].copy_from_slice(&alloy::hex::decode(&APP_CONTRACT[2..]).unwrap());
    let info = format!(
        "{}{}{}{}{}{}{}",
        hexs(&c),
        w(9),
        w(7),
        w(1),
        w(1),
        w(1),
        w(1)
    );
    answer(&chain, FACTORY, "infoOf(address)", &c, info);
    let payer = KeyRef::Native {
        seed: seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let signer = KeyRef::Ua {
        seed: seed.clone(),
        kind: 0x0132,
        account: 0,
        index: 0,
    };
    let entry = |name: &str| {
        json!({"type": "function", "name": name, "stateMutability": "nonpayable", "outputs": [], "inputs": [
            {"name": "id", "type": "bytes32"},
            {"name": "sig", "type": "tuple", "components": [{"name": "keyData", "type": "bytes"},
                {"name": "signature", "type": "bytes"}, {"name": "members", "type": "tuple[]", "components": [
                    {"name": "index", "type": "uint16"},
                    {"name": "members", "type": "tuple[]", "components": [{"name": "index", "type": "uint16"},
                        {"name": "sig", "type": "bytes"}]},
                    {"name": "sig", "type": "bytes"}]}]}]})
        .to_string()
    };
    let args = json!({"id": format!("0x{}", "11".repeat(32)),
        "sig": {"keyData": "0x", "signature": "0x", "members": []}})
    .to_string();
    let quote_by = |contract: &str, name: &str, p: KeyRef, k: KeyRef| {
        let (a, contract, e, args) = (a.clone(), contract.to_string(), entry(name), args.clone());
        async move {
            a.quote_app_call("local".into(), contract, e, args, p, k)
                .await
        }
    };
    let quote =
        |contract: &str, name: &str| quote_by(contract, name, payer.clone(), signer.clone());
    let got = quote(APP_CONTRACT, "putNote").await.unwrap();
    let q = got.quote.expect("the rows quote it");
    assert_eq!(
        q.gas_from,
        Some(scaas_sdk::op::GasSources {
            base: scaas_sdk::op::GasFrom::Chain,
            verify: scaas_sdk::op::GasFrom::Chain,
        })
    );
    // base + verify (with its 1000 signature bytes at 64 gas) + the intrinsic cost + the unsigned calldata at 64, plus half
    let calldata = 4 + 32 * 8;
    let g = 500_000 + 300_000 + 1000 * 64 + 21_000 + calldata * 64;
    assert_eq!(q.gas, Some(g + g / 2));
    assert!(got
        .review
        .iter()
        .any(|f| f.name == "entry" && f.value.starts_with("putNote(bytes32,")));
    // the twin without the entry's row: unquoted, the review still there
    let none = quote(APP_CONTRACT, "putOther").await.unwrap();
    assert!(none.quote.is_none());
    assert!(none.review.iter().any(|f| f.name == "contract"));
    assert_eq!(
        code(quote(TOKEN, "putNote").await),
        "AppDomainRefused",
        "a listed token"
    );
    // review A-6: a signer kind without a verify row, an `msig` signer: unquoted, never another kind's figure
    let mldsa = KeyRef::Ua {
        seed: seed.clone(),
        kind: 0x0130,
        account: 0,
        index: 0,
    };
    let q = quote_by(APP_CONTRACT, "putNote", payer.clone(), mldsa)
        .await
        .unwrap();
    assert!(q.quote.is_none(), "no verify row of the kind");
    let msig = KeyRef::Msig {
        ua: format!("0x{}", "22".repeat(32)),
        slots: vec![],
    };
    let q = quote_by(APP_CONTRACT, "putNote", payer.clone(), msig)
        .await
        .unwrap();
    assert!(q.quote.is_none(), "an msig signer");
    // review A-2: a payer that is no native EVM key is refused before the review, rows or none
    for name in ["putNote", "putOther"] {
        assert_eq!(
            code(quote_by(APP_CONTRACT, name, signer.clone(), signer.clone()).await),
            "Argument",
            "{name}"
        );
    }
}

/// docs/clients/pqchat-core.md, message-cost (the SDK's half): `quote_app_class_calls` prices calls of the scope's own class from
/// the gas rows alone, no contract named: each in its place, its regular gas with the regular part of a byte only, so that a call
/// whose state gas is above 2^24 fits a chain with that regular cap; the same row with a byte's largest regular part does not
/// (`GasAboveTxCap`), a length above the measured one is `GasCountUnknown`, an entry without a row `GasUnquoted`. One read for
/// both sizes, and no request where nothing has a figure or the question is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_class_call_is_quoted_without_its_contract() {
    let row = |entry: &str, kind: &str, gas: u64| scaas_sdk::GasBase {
        variant: None,
        per_item_also: None,
        entry: entry.into(),
        kind: kind.into(),
        fresh: false,
        gas,
        per_byte: Some(scaas_sdk::GasPerByte {
            input: "calldata".into(),
            gas: 64,
            regular: None,
            measured_max: None,
        }),
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        regular: None,
    };
    let rows = |byte: u64| {
        let mut put = row("putBlob", "app_7", 624_000);
        put.regular = Some(47_000);
        put.per_byte = Some(scaas_sdk::GasPerByte {
            input: "args.env".into(),
            gas: 1_538,
            regular: Some(byte),
            measured_max: Some(24_416),
        });
        scaas_sdk::GasRows {
            base: vec![put, row("transaction", "evm", 21_000)],
            verify: vec![scaas_sdk::GasVerify {
                signer: 0,
                gas: 0,
                sig_bytes: 65,
                margin: 0,
                per_item: None,
                line: Default::default(),
            }],
        }
    };
    let entry = |name: &str| {
        json!({"type": "function", "name": name, "stateMutability": "nonpayable", "outputs": [],
            "inputs": [{"name": "env", "type": "bytes"}]})
        .to_string()
    };
    let env = |n: usize| json!({"env": format!("0x{}", "00".repeat(n))}).to_string();
    // the rows' regular part of a byte, and what the largest call answers for it
    for (byte, largest) in [(2, "Ok"), (1_000, "GasAboveTxCap")] {
        let cap = Some(1 << 24);
        let (s, seed, chain) = on_fake_gas(None, scaas_rpc::Class::Named, rows(byte), cap).await;
        chain.lock().unwrap().block_gas_limit = 1 << 27;
        let mut d = desc(Some(APP_ID), &["scaas/class/v1/"]);
        d.class = Some(7);
        let a = AppCore::new(s.clone(), d).unwrap();
        let payer = KeyRef::Native {
            seed: seed.clone(),
            network: "evm".into(),
            index: 0,
        };
        let ask = |name: &str, args: Vec<String>, payer: &KeyRef| {
            let (a, e, p) = (a.clone(), entry(name), payer.clone());
            async move { a.quote_app_class_calls("local".into(), e, args, p).await }
        };
        let quiet = chain.lock().unwrap().requests.len();
        let none = ask("putOther", vec![env(64)], &payer).await.unwrap();
        assert_eq!(code(none.into_iter().next().unwrap()), "GasUnquoted");
        let over = ask("putBlob", vec![env(24_417)], &payer).await.unwrap();
        assert_eq!(code(over.into_iter().next().unwrap()), "GasCountUnknown");
        let ua = KeyRef::Ua {
            seed,
            kind: 0x0131,
            account: 0,
            index: 0,
        };
        assert_eq!(code(ask("putBlob", vec![env(64)], &ua).await), "Argument");
        let odd = vec![json!({"env": "0x0"}).to_string()];
        assert_eq!(code(ask("putBlob", odd, &payer).await), "Argument");
        assert!(a.app_class_call_measured("local", &entry("putBlob"), &env(64)));
        assert!(!a.app_class_call_measured("local", &entry("putBlob"), &env(24_417)));
        assert!(!a.app_class_call_measured("local", &entry("putOther"), &env(64)));
        assert_eq!(chain.lock().unwrap().requests.len(), quiet, "no request");

        let sizes = [64usize, 24_417, 24_416];
        let got = ask("putBlob", sizes.map(env).to_vec(), &payer).await;
        let mut got = got.unwrap().into_iter();
        let q = got.next().unwrap().unwrap();
        // the selector, two words and the bytes at 64 gas each, the intrinsic cost, the row's regular part
        let regular = 21_000 + 64 * (4 + 64 + 64) + 47_000 + byte * 64;
        let whole = regular + 577_000 + (1_538 - byte) * 64;
        assert_eq!((q.regular_gas, q.gas), (regular, Some(whole + whole / 2)));
        assert_eq!(code(got.next().unwrap()), "GasCountUnknown");
        assert_eq!(
            code(got.next().unwrap()),
            largest,
            "{byte} regular gas a byte"
        );
        let requests = chain.lock().unwrap().requests.clone();
        let fees = requests.iter().filter(|r| r.contains("eth_feeHistory"));
        assert_eq!(fees.count(), 1, "one read for every size");
        assert!(!requests.iter().any(|r| r.contains("eth_call")));
    }
}

/// message-cost, point 1 on a chain whose fees grow with the calldata (`L1Fee::Linea`: a send's fees are `linea_estimateGas`'s over
/// the call itself): a call with no contract to name has no such answer, so a class quote there is `GasUnquoted` by name and never
/// the figure without the raise; nothing is asked. Control: the same rows on a chain with no L1 fee, and on an OP Stack one, whose
/// L1 fee is read over public bytes and is in the cost.
#[tokio::test(flavor = "multi_thread")]
async fn a_class_quote_never_leaves_out_a_fee_the_send_pays() {
    use scaas_sdk::L1Fee;
    const L1: u128 = 7_000_000_000_000;
    let base = |entry: &str, kind: &str, gas: u64| scaas_sdk::GasBase {
        variant: None,
        per_item_also: None,
        entry: entry.into(),
        kind: kind.into(),
        fresh: false,
        gas,
        per_byte: Some(scaas_sdk::GasPerByte {
            input: "calldata".into(),
            gas: 64,
            regular: None,
            measured_max: None,
        }),
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        regular: None,
    };
    let entry = json!({"type": "function", "name": "putBlob", "stateMutability": "nonpayable", "outputs": [],
        "inputs": [{"name": "env", "type": "bytes"}]})
    .to_string();
    let args = json!({"env": format!("0x{}", "00".repeat(64))}).to_string();
    for (l1, want) in [
        (None, "Ok"),
        (Some(L1Fee::OpStack), "Ok"),
        (Some(L1Fee::Linea), "GasUnquoted"),
    ] {
        let rows = scaas_sdk::GasRows {
            base: vec![
                base("putBlob", "app_7", 47_000),
                base("transaction", "evm", 21_000),
            ],
            verify: vec![scaas_sdk::GasVerify {
                signer: 0,
                gas: 0,
                sig_bytes: 65,
                margin: 0,
                per_item: None,
                line: Default::default(),
            }],
        };
        let (named, none) = (scaas_rpc::Class::Named, Limits::default());
        let (s, seed, chain) = on_fake_l1(None, named, rows, None, vec![], none, l1).await;
        // `getL1Fee`'s answer, and every other call's
        let l1_fee = ("0x420000000000000000000000000000000000000f", "0x49948e0e");
        let answer = (l1_fee.0.into(), l1_fee.1.into(), format!("0x{L1:064x}"));
        chain.lock().unwrap().answers.push(answer);
        let mut d = desc(Some(APP_ID), &["scaas/raised/v1/"]);
        d.class = Some(7);
        let a = AppCore::new(s.clone(), d).unwrap();
        let payer = KeyRef::Native {
            seed,
            network: "evm".into(),
            index: 0,
        };
        let quiet = chain.lock().unwrap().requests.len();
        let q = a
            .quote_app_class_calls("local".into(), entry.clone(), vec![args.clone()], payer)
            .await
            .unwrap()
            .remove(0);
        let got = q.as_ref().map_or_else(|e| e.code(), |_| "Ok");
        assert_eq!(got, want, "{l1:?}");
        if let Ok(q) = &q {
            let gas = u128::from(q.gas_limit) * q.max_fee_per_gas.parse::<u128>().unwrap();
            let fee = q.max_cost.parse::<u128>().unwrap() - gas;
            assert_eq!(
                fee,
                if l1.is_some() { L1 } else { 0 },
                "{l1:?}: in the cost"
            );
        }
        let measured = a.app_class_call_measured("local", &entry, &args);
        assert_eq!(measured, want == "Ok", "{l1:?}: a figure to ask again with");
        let asked = chain.lock().unwrap().requests.len() - quiet;
        assert_eq!(asked > 0, want == "Ok", "{l1:?}: requests");
    }
}

/// Controller call 2026-11-30 (owner: no; the EIP-8037 gas ruling's rule for an operation with rows, as a registry write's
/// quote): `prepare_app_call` reads the rows `quote_app_call` reads (`(entry, "app_<class>", signer kind, not fresh)`, the
/// signer's verify row, the transaction row): the gas limit the larger of the estimate and the rows' figure, the regular bound
/// the rows' plus the estimate's excess over their figure (wave-2 review B-1: gas the rows do not describe is of unknown
/// kind; the base then named `Estimate`). A call whose estimate (20 M, regular + state) is above the 2^24 cap is prepared,
/// its regular bound the rows' plus the 20 M's excess; the estimate below the rows' figure gives the figure, the rows'
/// regular bound; without the entry's row the estimate stays whole (`GasAboveTxCap`).
#[tokio::test(flavor = "multi_thread")]
async fn prepare_app_call_takes_the_rows_regular_bound() {
    let base = |entry: &str, gas: u64, regular: Option<u64>| scaas_sdk::GasBase {
        variant: None,
        per_item_also: None,
        entry: entry.into(),
        kind: "app_7".into(),
        fresh: false,
        gas,
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        regular,
    };
    let tx = scaas_sdk::GasBase {
        variant: None,
        entry: "transaction".into(),
        kind: "evm".into(),
        per_byte: Some(scaas_sdk::GasPerByte {
            input: "calldata".into(),
            gas: 64,
            regular: None,
            measured_max: None,
        }),
        ..base("transaction", 21_000, None)
    };
    let verify = scaas_sdk::GasVerify {
        signer: 0x0132,
        gas: 300_000,
        sig_bytes: 1000,
        margin: 0,
        per_item: None,
        line: Default::default(),
    };
    let rows = scaas_sdk::GasRows {
        base: vec![base("putNote", 9_000_000, Some(100_000)), tx],
        verify: vec![verify],
    };
    let (s, seed, chain) =
        on_fake_gas(Some(FACTORY), scaas_rpc::Class::Named, rows, Some(1 << 24)).await;
    let mut d = desc(Some(APP_ID), &["scaas/rows/v1/"]);
    d.class = Some(7);
    let a = AppCore::new(s.clone(), d).unwrap();
    let mut c = [0u8; 32];
    c[12..].copy_from_slice(&alloy::hex::decode(&APP_CONTRACT[2..]).unwrap());
    let info = format!(
        "{}{}{}{}{}{}{}",
        hexs(&c),
        w(9),
        w(7),
        w(1),
        w(1),
        w(1),
        w(1)
    );
    answer(&chain, FACTORY, "infoOf(address)", &c, info);
    let payer = KeyRef::Native {
        seed: seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let entry = |name: &str| {
        json!({"type": "function", "name": name, "stateMutability": "nonpayable", "outputs": [], "inputs": [
            {"name": "id", "type": "bytes32"},
            {"name": "sig", "type": "tuple", "components": [{"name": "keyData", "type": "bytes"},
                {"name": "signature", "type": "bytes"}, {"name": "members", "type": "tuple[]", "components": [
                    {"name": "index", "type": "uint16"},
                    {"name": "members", "type": "tuple[]", "components": [{"name": "index", "type": "uint16"},
                        {"name": "sig", "type": "bytes"}]},
                    {"name": "sig", "type": "bytes"}]}]}]})
        .to_string()
    };
    let args = json!({"id": format!("0x{}", "11".repeat(32)),
        "sig": {"keyData": "0x", "signature": "0x", "members": []}})
    .to_string();
    let signer = KeyRef::Ua {
        seed: seed.clone(),
        kind: 0x0132,
        account: 0,
        index: 0,
    };
    let prep_by = |name: &str, k: Option<KeyRef>| {
        let (a, e, args, p) = (a.clone(), entry(name), args.clone(), payer.clone());
        async move {
            a.prepare_app_call("local".into(), APP_CONTRACT.into(), e, args, p, k)
                .await
        }
    };
    let prep = |name: &str| prep_by(name, Some(signer.clone()));
    let calldata: u64 = 4 + 32 * 8;
    let fixed = 21_000 + calldata * 64;
    // the rows' figure and regular bound: base (or its regular) + verify (with its signature bytes) + the transaction row
    let whole = |b: u64| b + 300_000 + 1000 * 64 + fixed;
    let fig = |b: u64| whole(b) + whole(b) / 2;
    chain.lock().unwrap().gas = 20_000_000;
    let q = prep("putNote").await.unwrap().quote.quote;
    assert_eq!(
        q.gas_limit, 20_000_000,
        "the estimate, above the rows' figure"
    );
    assert_eq!(
        q.regular_gas,
        whole(100_000) + 20_000_000 - whole(9_000_000),
        "the rows' regular bound plus the estimate's excess (B-1)"
    );
    assert_eq!(
        q.gas_from.as_ref().map(|f| &f.base),
        Some(&scaas_sdk::op::GasFrom::Estimate)
    );
    assert!(q.regular_gas < 1 << 24 && q.gas_limit > 1 << 24);
    // an excess that takes the regular bound over the cap is refused (B-1)
    chain.lock().unwrap().gas = whole(9_000_000) + (1 << 24);
    assert_eq!(code(prep("putNote").await), "GasAboveTxCap");
    chain.lock().unwrap().gas = 1_000_000;
    let q = prep("putNote").await.unwrap().quote.quote;
    assert_eq!(
        q.gas_limit,
        fig(9_000_000),
        "the rows' figure, above the estimate"
    );
    assert_eq!(q.regular_gas, whole(100_000), "the rows' regular bound");
    // the twin without the entry's row: the estimate whole, above the cap
    chain.lock().unwrap().gas = 20_000_000;
    assert_eq!(code(prep("putOther").await), "GasAboveTxCap");
    // and without the signer (a record another key signed): the estimate, whole
    assert_eq!(code(prep_by("putNote", None).await), "GasAboveTxCap");
    // owner 2026-12-01 (the tree-creation ruling): a measured figure the app holds (a PqChat tree row: regular 2 M, state
    // 18 M) quotes the call: its regular bound the figure's, not the estimate held whole; the gas limit the larger of the
    // estimate and (regular + state) x 1.05; the estimate's excess over the figure joins the regular bound (B-1)
    let measured = || {
        let (a, e, args, p) = (a.clone(), entry("putOther"), args.clone(), payer.clone());
        async move {
            a.prepare_app_call_measured(
                "local".into(),
                APP_CONTRACT.into(),
                e,
                args,
                p,
                2_000_000,
                18_000_000,
            )
            .await
        }
    };
    let q = measured().await.unwrap().quote.quote;
    assert_eq!(
        (q.gas_limit, q.regular_gas),
        (21_000_000, 2_000_000),
        "the measured figure, above the estimate (20 M)"
    );
    assert_eq!(
        q.gas_from.as_ref().map(|f| &f.base),
        Some(&scaas_sdk::op::GasFrom::App)
    );
    chain.lock().unwrap().gas = 25_000_000;
    let q = measured().await.unwrap().quote.quote;
    assert_eq!(
        (q.gas_limit, q.regular_gas),
        (25_000_000, 6_000_000),
        "the estimate above the figure: its excess joins the regular bound"
    );
    chain.lock().unwrap().gas = 20_000_000;
    // review B-5: a quote handed back with its regular gas raised above the cap is refused at the submit, nothing signed
    chain.lock().unwrap().gas = 1_000_000;
    let q = prep("putNote").await.unwrap().quote;
    // reviews R2-B-3, R2-E-2: its gas raised above the block (30 M on the fake), and its regular gas left 0 with the gas
    // above the cap (0 read as the gas): refused too
    for (gas_limit, regular_gas) in [
        (q.quote.gas_limit, (1 << 24) + 1),
        (30_000_001, q.quote.regular_gas),
        ((1 << 24) + 1, 0),
    ] {
        let mut raised = q.clone();
        raised.quote.gas_limit = gas_limit;
        raised.quote.regular_gas = regular_gas;
        assert_eq!(
            s.wallet()
                .submit_native_send(raised)
                .await
                .map(|_| ())
                .map_err(|e| e.code()),
            Err("GasAboveTxCap"),
            "{gas_limit} {regular_gas}"
        );
    }
    assert!(chain.lock().unwrap().sent.is_empty(), "nothing sent");
}

/// Owner 2026-12-01 (C-1-open, option (c)): on a chain with a per-transaction cap (2^24 here), an app call counted within its
/// row's measured counts (64 members) is quoted by the row, its regular bound under the cap: it prepares; one member more has
/// no row (M18: never extrapolated), so the estimate is held whole as regular (ARCH-POS-0033) and is above the cap:
/// `GasAboveTxCap` at prepare, nothing sent. A flat PqChat session's creation meets this at its 65th member key.
#[tokio::test(flavor = "multi_thread")]
async fn a_count_above_the_measured_range_is_refused_on_a_capped_chain() {
    let row = scaas_sdk::GasBase {
        variant: None,
        entry: "putList".into(),
        kind: "app_7".into(),
        fresh: false,
        gas: 100_000,
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: Some(scaas_sdk::GasPerItem {
            item: "members".into(),
            gas: 400_000,
            regular: Some(50_000),
            measured_max: Some(64),
        }),
        per_item_also: None,
        regular: Some(160_000),
    };
    let tx = scaas_sdk::GasBase {
        variant: None,
        entry: "transaction".into(),
        kind: "evm".into(),
        per_byte: Some(scaas_sdk::GasPerByte {
            input: "calldata".into(),
            gas: 64,
            regular: None,
            measured_max: None,
        }),
        per_item: None,
        regular: None,
        gas: 21_000,
        ..row.clone()
    };
    let verify = scaas_sdk::GasVerify {
        signer: 0x0132,
        gas: 300_000,
        sig_bytes: 0,
        margin: 0,
        per_item: None,
        line: Default::default(),
    };
    let rows = scaas_sdk::GasRows {
        base: vec![row, tx],
        verify: vec![verify],
    };
    let (s, seed, chain) = on_fake_tables(
        Some(FACTORY),
        scaas_rpc::Class::Named,
        rows,
        Some(1 << 24),
        vec![],
        Limits::default(),
    )
    .await;
    {
        // the estimate (all of it regular without a row) above 2^24, the block large enough for the rows' whole figure
        let mut c = chain.lock().unwrap();
        c.gas = 20_000_000;
        c.block_gas_limit = 200_000_000;
    }
    let mut d = desc(Some(APP_ID), &["scaas/cap64/v1/"]);
    d.class = Some(7);
    let a = AppCore::new(s.clone(), d).unwrap();
    let mut c = [0u8; 32];
    c[12..].copy_from_slice(&alloy::hex::decode(&APP_CONTRACT[2..]).unwrap());
    let out = format!(
        "{}{}{}{}{}{}{}",
        hexs(&c),
        w(9),
        w(7),
        w(1),
        w(1),
        w(1),
        w(1)
    );
    answer(&chain, FACTORY, "infoOf(address)", &c, out);
    let entry = json!({"type": "function", "name": "putList", "stateMutability": "nonpayable", "outputs": [], "inputs": [
        {"name": "members", "type": "bytes32[]"}]})
    .to_string();
    let signer = KeyRef::Ua {
        seed: seed.clone(),
        kind: 0x0132,
        account: 0,
        index: 0,
    };
    let payer = KeyRef::Native {
        seed: seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let prep = |n: usize| {
        let args = json!({"members": vec![format!("0x{}", "11".repeat(32)); n]}).to_string();
        let (a, e, p, k) = (a.clone(), entry.clone(), payer.clone(), signer.clone());
        async move {
            a.prepare_app_call("local".into(), APP_CONTRACT.into(), e, args, p, Some(k))
                .await
                .map(|x| x.quote.quote)
        }
    };
    let q = prep(64).await.unwrap();
    assert!(
        q.regular_gas <= 1 << 24 && q.gas_limit > 1 << 24,
        "64: the row's figure, its regular bound under the cap ({} / {})",
        q.regular_gas,
        q.gas_limit
    );
    assert_eq!(
        prep(65).await.map(|_| ()).map_err(|e| e.code()),
        Err("GasAboveTxCap"),
        "65: above the measured range, the estimate whole"
    );
    assert!(chain.lock().unwrap().sent.is_empty(), "nothing sent");
}

/// Wave-2 review B-3, C-1, X-1: an app's gas rows answer only (1) a contract whose factory record names the app's class (a
/// contract of class 0, the factory's record of none, is quoted by the estimate, whole, even with the entry's row present), (2)
/// a count within the rows' measured counts (above it: no row, the estimate whole, never `GasCountUnknown`), and (3) for an
/// ML-DSA signer, the chain's verify path: its row of no path where the registry's verifier names a precompile, its `cache` row
/// where it names none (no `cache` row: the estimate, whole); each with its control.
#[tokio::test(flavor = "multi_thread")]
async fn app_rows_follow_the_class_the_counts_and_the_verify_path() {
    let base = |entry: &str, gas: u64| scaas_sdk::GasBase {
        variant: None,
        entry: entry.into(),
        kind: "app_7".into(),
        fresh: false,
        gas,
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        per_item_also: None,
        regular: None,
    };
    let tx = scaas_sdk::GasBase {
        variant: None,
        entry: "transaction".into(),
        kind: "evm".into(),
        per_byte: Some(scaas_sdk::GasPerByte {
            input: "calldata".into(),
            gas: 64,
            regular: None,
            measured_max: None,
        }),
        ..base("transaction", 21_000)
    };
    let list = scaas_sdk::GasBase {
        variant: None,
        per_item: Some(scaas_sdk::GasPerItem {
            item: "members".into(),
            gas: 1_000,
            regular: None,
            measured_max: Some(2),
        }),
        ..base("putList", 100_000)
    };
    let verify = |signer: u16, gas: u64, path: Option<&str>| scaas_sdk::GasVerify {
        signer,
        gas,
        sig_bytes: 0,
        margin: 0,
        per_item: None,
        line: scaas_sdk::GasLine {
            path: path.map(Into::into),
            ..Default::default()
        },
    };
    let rows = scaas_sdk::GasRows {
        base: vec![list, tx],
        verify: vec![],
    };
    // the verify rows in a module table: the chain profile's own rows, measured on that chain, answer as they are (X-1)
    let module = scaas_sdk::GasTable {
        name: "rowsb".into(),
        family: "evm".into(),
        rows: scaas_sdk::GasRows {
            base: vec![],
            verify: vec![
                verify(0x0132, 300_000, None),
                verify(0x0131, 123_000, None),
                verify(0x0131, 4_000_000, Some("cache")),
                verify(0x0130, 81_000, None),
            ],
        },
    };
    let (s, seed, chain) = on_fake_tables(
        Some(FACTORY),
        scaas_rpc::Class::Named,
        rows,
        Some(1 << 24),
        vec![module],
        Limits::default(),
    )
    .await;
    let mut d = desc(Some(APP_ID), &["scaas/rowsb/v1/"]);
    d.class = Some(7);
    let a = AppCore::new(s.clone(), d).unwrap();
    let info = |contract: &str, class: u64| {
        let mut c = [0u8; 32];
        c[12..].copy_from_slice(&alloy::hex::decode(&contract[2..]).unwrap());
        let out = format!(
            "{}{}{}{}{}{}{}",
            hexs(&c),
            w(9),
            w(class),
            w(1),
            w(1),
            w(1),
            w(1)
        );
        answer(&chain, FACTORY, "infoOf(address)", &c, out);
    };
    const OTHER: &str = "0x00000000000000000000000000000000000000bb";
    info(APP_CONTRACT, 7);
    info(OTHER, 0);
    let payer = KeyRef::Native {
        seed: seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let ua = |kind: u16| KeyRef::Ua {
        seed: seed.clone(),
        kind,
        account: 0,
        index: 0,
    };
    let entry = json!({"type": "function", "name": "putList", "stateMutability": "nonpayable", "outputs": [], "inputs": [
        {"name": "members", "type": "bytes32[]"}]})
    .to_string();
    let args = |n: usize| json!({"members": vec![format!("0x{}", "11".repeat(32)); n]}).to_string();
    let prep = |contract: &str, n: usize, k: KeyRef| {
        let (a, c, e, args, p) = (
            a.clone(),
            contract.to_string(),
            entry.clone(),
            args(n),
            payer.clone(),
        );
        async move {
            a.prepare_app_call("local".into(), c, e, args, p, Some(k))
                .await
                .map(|x| x.quote.quote)
        }
    };
    let rows_quoted = |q: &scaas_sdk::op::SubmitQuote| {
        q.gas_from.as_ref().map(|f| f.base.clone()) != Some(scaas_sdk::op::GasFrom::Estimate)
    };
    chain.lock().unwrap().gas = 50_000;
    // (1) the class: the app's own contract quoted by the rows; a contract the factory records as class 0 by the estimate
    let q = prep(APP_CONTRACT, 2, ua(0x0132)).await.unwrap();
    assert!(rows_quoted(&q) && q.gas_limit > 50_000, "control: the rows");
    let q = prep(OTHER, 2, ua(0x0132)).await.unwrap();
    assert_eq!(
        (q.gas_limit, q.regular_gas),
        (50_000, 50_000),
        "B-3: no class, no row"
    );
    // (2) a count above the rows' measured counts: no row, the estimate whole (C-1)
    let q = prep(APP_CONTRACT, 3, ua(0x0132)).await.unwrap();
    assert_eq!(
        (q.gas_limit, q.regular_gas),
        (50_000, 50_000),
        "C-1: above the measured counts"
    );
    // (3) an ML-DSA signer: the precompile named, its row; none named, a `cache` row only
    let v = "0x00000000000000000000000000000000000000cc";
    let mut vw = [0u8; 32];
    vw[12..].copy_from_slice(&alloy::hex::decode(&v[2..]).unwrap());
    for k in [0x0130u64, 0x0131] {
        answer(
            &chain,
            REGISTRY,
            "verifierOf(uint16)",
            &word32(k),
            hexs(&vw),
        );
    }
    let precompile = |p: u64| answer(&chain, v, "PRECOMPILE()", &[], w(p));
    precompile(0x13);
    let named = prep(APP_CONTRACT, 2, ua(0x0131)).await.unwrap();
    assert!(rows_quoted(&named), "X-1 control: the precompile's row");
    let q = prep(APP_CONTRACT, 2, ua(0x0130)).await.unwrap();
    assert!(rows_quoted(&q), "X-1 control: ML-DSA-44's row of no path");
    precompile(0);
    let cached = prep(APP_CONTRACT, 2, ua(0x0131)).await.unwrap();
    assert!(rows_quoted(&cached), "X-1: the cache row");
    let m = |g: u64| g + g / 2;
    let d = (cached.gas_limit - named.gas_limit).abs_diff(m(4_000_000) - m(123_000));
    assert!(
        d <= 1,
        "X-1: the cache row's gas, not the precompile's ({d})"
    );
    let q = prep(APP_CONTRACT, 2, ua(0x0130)).await.unwrap();
    assert_eq!(
        (q.gas_limit, q.regular_gas),
        (50_000, 50_000),
        "X-1: the cached path, no cache row"
    );
    // (4) review B-3-open: `review_app_call` is `quote_app_call`'s review and contract checks with no row read, `quote` none
    let review = |c: &str| {
        let (a, c, e, args, p) = (
            a.clone(),
            c.to_string(),
            entry.clone(),
            args(2),
            payer.clone(),
        );
        async move { a.review_app_call("local".into(), c, e, args, p).await }
    };
    let quoted = a
        .quote_app_call(
            "local".into(),
            APP_CONTRACT.into(),
            entry.clone(),
            args(2),
            payer.clone(),
            ua(0x0131),
        )
        .await
        .unwrap();
    assert!(quoted.quote.is_some(), "control: the rows quote it");
    let r = review(APP_CONTRACT).await.unwrap();
    assert_eq!((r.review, r.quote), (quoted.review, None));
    assert_eq!(
        review(FACTORY).await.map(|_| ()).map_err(|e| e.code()),
        Err("AppDomainRefused"),
        "the contract checks kept"
    );
}

/// Wave-2 review B-6: a tree plan's limits are the quote's two caps: the block gas limit (30 M on the fake) or a lower
/// `Limits::max_gas`, and the lower of the chain's 2^24 and `Limits::max_regular_gas`; the control, default limits.
#[cfg(feature = "pqchat-records")]
#[tokio::test(flavor = "multi_thread")]
async fn tree_limits_take_the_app_limits() {
    let limits = Limits {
        max_gas: Some(20_000_000),
        max_regular_gas: Some(10_000_000),
        ..Limits::default()
    };
    for (i, (l, want)) in [
        (limits, (20_000_000, Some(10_000_000))),
        (Limits::default(), (30_000_000, Some(1 << 24))),
    ]
    .into_iter()
    .enumerate()
    {
        let (s, _, _) = on_fake_tables(
            None,
            scaas_rpc::Class::Named,
            Default::default(),
            Some(1 << 24),
            vec![],
            l,
        )
        .await;
        let label = format!("scaas/treelim{i}/v1/");
        let a = AppCore::new(s, desc(None, &[&label])).unwrap();
        let got = a.pqchat_tree_limits("local").await.unwrap();
        assert_eq!((got.block, got.tx_regular), want);
    }
}

/// Controller call 2026-11-22 (CLI-SDK-0033): one handle given twice in one call is `Argument`, before any lock is taken (it
/// waited on itself before: each handle's lock is taken in turn); every call over handles goes through that one path. Each
/// refusal beside its twin (two distinct handles), and each call run on its own thread under a 20 s bound, so a hang is a
/// failure, not a stuck suite.
#[tokio::test(flavor = "multi_thread")]
async fn a_handle_twice_in_one_call_is_refused() {
    use scaas_sdk::app_core::{AppKeyUsage, AppNonce};
    let (s, seed) = sdk().await;
    let a = AppCore::new(s.clone(), desc(None, &["scaas/dup/v1/"])).unwrap();
    let k = a.random_key(&seed, AppKeyUsage::Derive).unwrap();
    let k2 = a.random_key(&seed, AppKeyUsage::Derive).unwrap();
    let w = a.random_key(&seed, AppKeyUsage::KeyWrap).unwrap();
    let d = a.random_key(&seed, AppKeyUsage::Data).unwrap();
    let bounded = |f: Box<dyn FnOnce() -> &'static str + Send>| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_secs(20))
            .unwrap_or("hung")
    };
    let (a1, k1, k1b) = (a.clone(), k.clone(), k.clone());
    assert_eq!(
        bounded(Box::new(move || code(a1.same_key(k1, k1b)))),
        "Argument"
    );
    let (a1, k1, k2b) = (a.clone(), k.clone(), k2.clone());
    assert_eq!(
        bounded(Box::new(move || code(a1.same_key(k1, k2b)))),
        "Ok",
        "the twin"
    );
    let (a1, w1, w1b) = (a.clone(), w.clone(), w.clone());
    assert_eq!(
        bounded(Box::new(move || code(a1.seal_key(w1, w1b, vec![])))),
        "Argument"
    );
    let (a1, w1, d1) = (a.clone(), w.clone(), d.clone());
    assert_eq!(
        bounded(Box::new(move || code(a1.seal_key(w1, d1, vec![])))),
        "Ok",
        "the twin"
    );
    let (a1, k1, k1b) = (a.clone(), k.clone(), k.clone());
    assert_eq!(
        bounded(Box::new(move || code(a1.derive(
            vec![k1, k1b],
            vec![],
            b"scaas/dup/v1/x".to_vec(),
            vec![],
            AppKeyUsage::Derive,
            false
        )))),
        "Argument"
    );
    let (a1, d1, n1) = (a.clone(), d.clone(), k.clone());
    assert_eq!(
        bounded(Box::new(move || code(a1.seal(
            d1,
            AppNonce::FromHandle(n1),
            vec![],
            b"x".to_vec()
        )))),
        "Ok",
        "a nonce handle beside its key"
    );
}

/// A scope's calls after the seed's lock and the next unlock: served again from the new arena (the scope over the old one
/// is not kept), the old handles revoked; between the two `WalletLocked`.
#[tokio::test(flavor = "multi_thread")]
async fn scope_after_lock_and_unlock() {
    let (s, seed) = sdk().await;
    let a = AppCore::new(s.clone(), desc(None, &["scaas/appz/v1/"])).unwrap();
    let k = a.random_key(&seed, AppKeyUsage::Derive).unwrap();
    assert!(a
        .mac_derive(k.clone(), vec![1], AppKeyUsage::Derive)
        .is_ok());
    s.vault().lock(seed.clone()).await;
    assert_eq!(
        code(a.random_key(&seed, AppKeyUsage::Derive)),
        "WalletLocked"
    );
    s.vault()
        .unlock(
            seed.clone(),
            scaas_sdk::vault::Unlock::Passphrase(sec(PASS)),
        )
        .await
        .unwrap();
    let k2 = a.random_key(&seed, AppKeyUsage::Derive).unwrap();
    assert!(a.mac_derive(k2, vec![1], AppKeyUsage::Derive).is_ok());
    assert!(matches!(
        code(a.mac_derive(k, vec![1], AppKeyUsage::Derive)),
        "KeyRevoked" | "AppHandleForeign"
    ));
}

/// Owner ruling A-3 (2026-11-23), review T26 A-3 (b): the app root and its derivations never leave, by any path: neither
/// `seal_key` nor a KEM wrap to a key the caller chose (`AppKeyRooted`), the root and a key derived from it alike. The twin
/// the ruling keeps: a drawn key (an epoch, vault or file key) wraps to a caller's KEM key for an offline recipient.
#[tokio::test(flavor = "multi_thread")]
async fn the_app_root_never_leaves_by_a_kem_wrap() {
    let (s, seed) = sdk().await;
    let a = AppCore::new(s.clone(), desc(Some(APP_ID), &["scaas/appc/v1/"])).unwrap();
    let w = Wallet::from_mnemonic(REPO, "").unwrap();
    let kem_pk = w.ua_key(0x0131, 0, 0).unwrap().kem_key(0).unwrap().kem_pk();
    let label = b"scaas/appc/v1/wrap".to_vec();
    let root = a.app_root_key(ua(&seed, 0x0108)).unwrap();
    let child = a
        .derive(
            vec![root.clone()],
            vec![],
            label.clone(),
            b"c".to_vec(),
            AppKeyUsage::Derive,
            false,
        )
        .unwrap();
    for (what, k) in [("root", root), ("derived", child)] {
        assert_eq!(
            code(a.kem_wrap_to_key(kem_pk.clone(), k, label.clone(), b"ctx".to_vec())),
            "AppKeyRooted",
            "{what}"
        );
    }
    let epoch = a.random_key(&seed, AppKeyUsage::Derive).unwrap();
    assert!(
        a.kem_wrap_to_key(kem_pk, epoch, label, b"ctx".to_vec())
            .is_ok(),
        "a drawn key wraps to a caller's KEM key"
    );
}

/// CLI-PQC-0018 F3 (NODE-GW-0009): `relay_app_call` posts the signed record's call to the chain profile's gateways as the job API's
/// `{chain, op: {entry, contract, token, args, validUntil}}`, an `int8` as a JSON number, nothing simulated; `true` when a
/// gateway queued it, `false` when every gateway refused; a kind no app factory class names and an entry or arguments that do
/// not parse are `Argument`, nothing posted; a SCaaS contract of the chain profile is `AppDomainRefused`.
#[tokio::test(flavor = "multi_thread")]
async fn relay_app_call_posts_the_job_to_the_gateways() {
    let chain = fake();
    let url = serve(chain.clone()).await;
    let mut p = chain_profile();
    p.chain_uid = fake_chain::uid_of(&chain.lock().unwrap().genesis); // the derived word (NET-ALL-0022)
    p.rpc[0].url = url.clone();
    p.gateways = vec![EndpointConfig {
        url,
        class: scaas_rpc::Class::Named,
        label: None,
        auth: None,
    }];
    let s = Sdk::open(SdkConfig {
        chain_profiles: vec![p],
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
    let a = AppCore::new(s.clone(), desc(Some(APP_ID), &["scaas/relay/v1/"])).unwrap();
    // the contract's `voteEntry(PqTopicVote v, UASig sig)` (IPqChat; the node's door test posts the same body)
    let entry = json!({"type": "function", "name": "voteEntry", "stateMutability": "nonpayable", "outputs": [], "inputs": [
        {"name": "v", "type": "tuple", "components": [{"name": "entryId", "type": "bytes32"},
            {"name": "voter", "type": "bytes32"}, {"name": "value", "type": "int8"}, {"name": "seq", "type": "uint64"}]},
        {"name": "sig", "type": "tuple", "components": [{"name": "keyData", "type": "bytes"},
            {"name": "signature", "type": "bytes"}, {"name": "members", "type": "tuple[]", "components": [
                {"name": "index", "type": "uint16"}, {"name": "sig", "type": "bytes"}]}]}]})
    .to_string();
    let (id, voter) = (
        format!("0x{}", "11".repeat(32)),
        format!("0x{}", "a1".repeat(32)),
    );
    let args = json!({"v": {"entryId": id, "voter": voter, "value": "-1", "seq": "3"},
        "sig": {"keyData": "0x01", "signature": "0xabcd", "members": []}})
    .to_string();
    let relay = |kind: &str, contract: &str, entry: &str, args: &str| {
        let (a, k, c, e, x) = (
            a.clone(),
            kind.to_string(),
            contract.to_string(),
            entry.to_string(),
            args.to_string(),
        );
        async move { a.relay_app_call("local".into(), k, c, e, x).await }
    };
    let upper = APP_CONTRACT.replace("aa", "AA");
    let r = relay("pqchat", &upper, &entry, &args).await.unwrap();
    let queued = scaas_sdk::app_core::AppRelay {
        queued: true,
        refused: vec![],
        unreachable: 0,
    };
    assert_eq!(r, queued);
    let body: serde_json::Value = {
        let c = chain.lock().unwrap();
        assert_eq!(c.gw_paths.last().map(String::as_str), Some("/v1/op"));
        serde_json::from_str(c.bodies.last().unwrap()).unwrap()
    };
    assert_eq!(body["chain"], json!(CHAIN_ID));
    let op = &body["op"];
    let named = (&op["entry"], &op["contract"], &op["token"]);
    assert_eq!(
        named,
        (&json!("voteEntry"), &json!("pqchat"), &json!(APP_CONTRACT))
    );
    assert_eq!(
        op["args"]["v"]["value"],
        json!(-1),
        "an int8 as a JSON number"
    );
    assert_eq!(
        op["args"]["v"]["seq"],
        json!("3"),
        "a uint64 as its decimal string"
    );
    assert_eq!(op["args"]["sig"]["signature"], json!("0xabcd"));
    let until: u64 = op["validUntil"].as_str().unwrap().parse().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let window = Limits::default().max_valid_secs;
    assert!(
        until > now && until <= now + window + 60,
        "now plus the chain profile's window"
    );
    assert!(chain.lock().unwrap().sent.is_empty(), "no transaction");
    let posted = chain.lock().unwrap().bodies.len();
    let (e, x) = (entry.as_str(), args.as_str());
    let refusals = [
        ("token", APP_CONTRACT, e, x, "Argument"),
        ("pqvault", APP_CONTRACT, e, x, "Argument"),
        ("pqchat", APP_CONTRACT, "{}", x, "Argument"),
        ("pqchat", APP_CONTRACT, e, "{\"v\": 1}", "Argument"),
        ("pqchat", TOKEN, e, x, "AppDomainRefused"),
    ];
    for (kind, contract, e, x, want) in refusals {
        let got = code(relay(kind, contract, e, x).await);
        assert_eq!(got, want, "{kind} {contract}");
    }
    assert_eq!(chain.lock().unwrap().bodies.len(), posted, "nothing posted");
    chain.lock().unwrap().gw = fake_chain::Gw::Refuse;
    let r = relay("pqchat", APP_CONTRACT, &entry, &args).await.unwrap();
    assert!(
        !r.queued && r.refused.len() == 1 && r.unreachable == 0,
        "{r:?}"
    );
    chain.lock().unwrap().gw = fake_chain::Gw::Down;
    let r = relay("pqchat", APP_CONTRACT, &entry, &args).await.unwrap();
    assert!(
        !r.queued && r.refused.is_empty() && r.unreachable == 1,
        "{r:?}"
    );
}
