// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! chain-uid-derived T7a (NET-ALL-22, the non-EVM rule; spec 2026-12-02-chain-uid-derived §7, §9): a Soroban, Solana, NEAR or
//! Algorand chain profile names its identity in `FamilyParams`, and `Sdk::open` refuses a `chain_uid` that is not the word
//! derived from it (`Argument`). Each profile is built from a row of `smartcontracts/vectors/chainuid/chain_uid.json`'s `family`
//! section (the native identity in, the row's `chainUid` as the pin), so a test cannot agree with a wrong input it shares with
//! the code. The old shapes (the raw identity as the word, `family_params: None`), malformed identities and one word in two
//! profiles are refused. The check needs no family feature.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use base64::Engine as _;
use scaas_rpc::{Class, Policy};
use scaas_sdk::{
    ChainProfile, EndpointConfig, Family, FamilyParams, Finality, Limits, RuntimeChoice, Sdk,
    SdkConfig, SdkError,
};
use serde_json::Value;

/// A Soroban XLM SAC (`C…`) of the family vectors.
const SAC: &str = "CAMHDNEG2ZXXWYOLW5477KCFDBDUURRDVQRXCXX3RAYVTIUBOHZDSRC3";
/// The standalone network's passphrase, whose SHA-256 is the `soroban-standalone` row's identity.
const PASSPHRASE: &str = "Standalone Network ; February 2017";

/// The KAT's `family` row `name`: its family, its identity bytes, its `chainUid`.
fn row(name: &str) -> (String, Vec<u8>, String) {
    let p = format!(
        "{}/../../smartcontracts/vectors/chainuid/chain_uid.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let kat: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let r = kat["family"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap_or_else(|| panic!("no row {name}"));
    let id = r["identity"].as_str().unwrap();
    (
        r["family"].as_str().unwrap().into(),
        (0..id.len() / 2 - 1)
            .map(|i| u8::from_str_radix(&id[2 + 2 * i..4 + 2 * i], 16).unwrap())
            .collect(),
        r["chainUid"].as_str().unwrap().into(),
    )
}

fn b58(b: &[u8]) -> String {
    bs58::encode(b).into_string()
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn hex(b: &[u8]) -> String {
    format!(
        "0x{}",
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    )
}

fn profile(
    key: &str,
    family: Family,
    chain_uid: &str,
    params: Option<FamilyParams>,
) -> ChainProfile {
    ChainProfile {
        key: key.into(),
        family,
        chain_id: None,
        chain_uid: chain_uid.into(),
        rpc: vec![EndpointConfig {
            url: "http://127.0.0.1:1/".into(),
            class: Class::Named,
            label: None,
            auth: None,
        }],
        rpc_policy: Policy::Failover,
        gateways: vec![],
        registry: None,
        factory: None,
        router: None,
        finality: Finality::Finalized,
        tx_gas_cap: None,
        gas: Default::default(),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: Policy::Failover,
        gas_opt_in: vec![],
        dexes: vec![],
        wrappers: vec![],
        tokens: vec![],
        l1_fee: None,
        pinned_reads: true,
        disabled_kinds: vec![],
        family_params: params,
    }
}

/// The four families' profiles from their KAT rows: (key, family, the row's word, the params naming the identity).
fn kat_profiles() -> Vec<ChainProfile> {
    let (_, sol, sol_uid) = row("solana-kat");
    let (_, near, near_uid) = row("near-kat");
    let (_, alg, alg_uid) = row("algorand-vectors");
    let (_, sor, sor_uid) = row("soroban-standalone");
    assert_eq!(sor, scaas_ua::sha256(PASSPHRASE.as_bytes()).to_vec());
    vec![
        profile(
            "solana-local",
            Family::Solana,
            &sol_uid,
            Some(FamilyParams::Solana {
                program: b58(&[0x51; 32]),
                genesis: b58(&sol),
            }),
        ),
        profile(
            "near-local",
            Family::Near,
            &near_uid,
            Some(FamilyParams::Near {
                genesis: b58(&near),
            }),
        ),
        profile(
            "algorand-local",
            Family::Algorand,
            &alg_uid,
            Some(FamilyParams::Algorand { genesis: b64(&alg) }),
        ),
        profile(
            "soroban-local",
            Family::Soroban,
            &sor_uid,
            Some(FamilyParams::Soroban {
                passphrase: PASSPHRASE.into(),
                xlm_sac: SAC.into(),
            }),
        ),
    ]
}

async fn open(chain_profiles: Vec<ChainProfile>) -> &'static str {
    let r = Sdk::open(SdkConfig {
        chain_profiles,
        store: scaas_sdk::vault::MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await;
    match r {
        Ok(_) => "Ok",
        Err(SdkError::Argument) => "Argument",
        Err(e) => e.code(),
    }
}

/// Each family's KAT profile opens alone and all four together (four words, four chains).
#[tokio::test]
async fn a_profile_from_its_kat_row_opens() {
    for p in kat_profiles() {
        let k = p.key.clone();
        assert_eq!(open(vec![p]).await, "Ok", "{k}");
    }
    assert_eq!(open(kat_profiles()).await, "Ok");
}

/// The old shapes are refused: the raw identity as the word (Soroban's: the network id, `sha256(passphrase)`), and a profile
/// of these families without its params.
#[tokio::test]
async fn the_old_shapes_are_refused() {
    let rows = [
        "solana-kat",
        "near-kat",
        "algorand-vectors",
        "soroban-standalone",
    ];
    for (p, name) in kat_profiles().into_iter().zip(rows) {
        let mut raw = p.clone();
        raw.chain_uid = hex(&row(name).1);
        assert_eq!(
            open(vec![raw]).await,
            "Argument",
            "{name}: the raw identity"
        );
        let mut none = p.clone();
        none.family_params = None;
        assert_eq!(open(vec![none]).await, "Argument", "{name}: no params");
    }
}

/// A word of another family, the right identity under another label, is refused (`other-family`).
#[tokio::test]
async fn another_familys_word_is_refused() {
    let (_, id, near_uid) = row("near-kat");
    let p = profile(
        "solana-local",
        Family::Solana,
        &near_uid,
        Some(FamilyParams::Solana {
            program: b58(&[0x51; 32]),
            genesis: b58(&id),
        }),
    );
    assert_eq!(open(vec![p]).await, "Argument");
}

/// Malformed identities are refused: 31 and 33 bytes in base58 (Solana, NEAR) and base64 (Algorand), hex in a base58 field,
/// base58 in Algorand's base64 field.
#[tokio::test]
async fn malformed_identities_are_refused() {
    let (_, id, uid) = row("near-kat");
    let near = |g: String| {
        profile(
            "near-local",
            Family::Near,
            &uid,
            Some(FamilyParams::Near { genesis: g }),
        )
    };
    for g in [
        b58(&id[..31]),
        b58(&[id.as_slice(), &[0]].concat()),
        hex(&id),
        id.iter().map(|x| format!("{x:02x}")).collect(),
    ] {
        assert_eq!(open(vec![near(g.clone())]).await, "Argument", "near {g}");
    }
    let (_, sid, suid) = row("solana-kat");
    for g in [
        b58(&sid[..31]),
        b58(&[sid.as_slice(), &[0]].concat()),
        hex(&sid),
    ] {
        let p = profile(
            "solana-local",
            Family::Solana,
            &suid,
            Some(FamilyParams::Solana {
                program: b58(&[0x51; 32]),
                genesis: g.clone(),
            }),
        );
        assert_eq!(open(vec![p]).await, "Argument", "solana {g}");
    }
    let (_, aid, auid) = row("algorand-vectors");
    for g in [
        b64(&aid[..31]),
        b64(&[aid.as_slice(), &[0]].concat()),
        b58(&aid),
        hex(&aid),
    ] {
        let p = profile(
            "algorand-local",
            Family::Algorand,
            &auid,
            Some(FamilyParams::Algorand { genesis: g.clone() }),
        );
        assert_eq!(open(vec![p]).await, "Argument", "algorand {g}");
    }
}

/// One word in two profiles is refused, whatever the family (the control: each opens alone).
#[tokio::test]
async fn one_word_in_two_profiles_is_refused() {
    let p = kat_profiles().remove(1);
    let mut q = p.clone();
    q.key = "near-other".into();
    assert_eq!(open(vec![q.clone()]).await, "Ok");
    assert_eq!(open(vec![p, q]).await, "Argument");
}

/// Review C-1: an identity is bounded by length before it is decoded. Base58 decoding costs the square of its input, so a
/// megabyte in a genesis field (here 4 MiB of base58, far past any test deadline when decoded) must be refused by its length (at most 44 characters for 32 bytes), not after a decode that
/// runs for minutes; Algorand's base64 of 32 bytes is exactly 44 characters. The result is `Argument` either way: what this
/// test checks is that it returns (its mutant, the guard removed, is killed by the deadline).
#[tokio::test]
async fn an_oversized_identity_is_refused_before_it_is_decoded() {
    let (_, _, uid) = row("near-kat");
    for g in ["2".repeat(45), "2".repeat(1 << 22)] {
        let n = g.len();
        let p = profile(
            "near-local",
            Family::Near,
            &uid,
            Some(FamilyParams::Near { genesis: g }),
        );
        assert_eq!(open(vec![p]).await, "Argument", "near, {n} characters");
    }
    let (_, _, auid) = row("algorand-vectors");
    for g in ["A".repeat(48), "A".repeat(1 << 20)] {
        let n = g.len();
        let p = profile(
            "algorand-local",
            Family::Algorand,
            &auid,
            Some(FamilyParams::Algorand { genesis: g }),
        );
        assert_eq!(open(vec![p]).await, "Argument", "algorand, {n} characters");
    }
}
