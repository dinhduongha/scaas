// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! chain-uid-derived T7a, T7b (NET-ALL-0022, the non-EVM rule; spec 2026-12-02-chain-uid-derived §7, §9): a Soroban, Solana,
//! NEAR, Algorand, Sui, Cosmos, Aptos or GRAM chain profile names its identity in `FamilyParams`, and `Sdk::open` refuses a
//! `chain_uid` that is not the word derived from it (`Argument`). Each chain profile is built from a row of `smartcontracts/vectors/chainuid/chain_uid.json`'s `family`
//! section (the native identity in, the row's `chainUid` as the pin), so a test cannot agree with a wrong input it shares with
//! the code. The old shapes (the raw identity as the word, `family_params: None`), malformed identities and one word in two
//! chain profiles are refused. The check needs no family feature.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "common/in_time.rs"]
mod in_time;

use base64::Engine as _;
use in_time::in_time;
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

fn chain_profile(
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
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        gas_opt_in: vec![],
        dexes: vec![],
        wrappers: vec![],
        tokens: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: params,
    }
}

fn ep() -> Vec<EndpointConfig> {
    chain_profile("x", Family::Evm, "", None).rpc
}

fn cosmos(genesis: String, initial_height: u64) -> FamilyParams {
    FamilyParams::Cosmos {
        chain_id: "cosmoshub-4".into(),
        rest: ep(),
        rest_policy: Policy::Failover,
        denom: "uatom".into(),
        prefix: "cosmos".into(),
        genesis,
        initial_height,
    }
}

fn sui(genesis_checkpoint: String) -> FamilyParams {
    FamilyParams::Sui {
        graphql: ep(),
        graphql_policy: Policy::Failover,
        genesis_checkpoint,
    }
}

fn ton(id: &[u8]) -> FamilyParams {
    FamilyParams::Ton {
        zero_state_root: b64(&id[..32]),
        zero_state_file: b64(&id[32..]),
    }
}

fn aptos(chain_id: u8) -> FamilyParams {
    FamilyParams::Aptos {
        chain_id,
        package: format!("0x{}", "aa".repeat(32)),
    }
}

/// CometBFT's hex form: upper case, no `0x`.
fn comet_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

/// T7b: the Sui, Cosmos, Aptos and GRAM chain profiles from the KAT's public-network rows (identities read 2026-12-03; Cosmos Hub's
/// first block at its `initial_height` 5 200 791).
fn kat_profiles_t7b() -> Vec<ChainProfile> {
    let (_, s, s_uid) = row("sui-testnet");
    let (_, c, c_uid) = row("cosmos-mainnet");
    let (_, a, a_uid) = row("aptos-testnet");
    let (_, t, t_uid) = row("ton-testnet");
    vec![
        chain_profile("sui-testnet", Family::Sui, &s_uid, Some(sui(b58(&s)))),
        chain_profile(
            "cosmos-mainnet",
            Family::Cosmos,
            &c_uid,
            Some(cosmos(comet_hex(&c), 5_200_791)),
        ),
        chain_profile("aptos-testnet", Family::Aptos, &a_uid, Some(aptos(a[0]))),
        chain_profile("ton-testnet", Family::Ton, &t_uid, Some(ton(&t))),
    ]
}

/// The four families' chain profiles from their KAT rows: (key, family, the row's word, the params naming the identity).
fn kat_profiles() -> Vec<ChainProfile> {
    let (_, sol, sol_uid) = row("solana-kat");
    let (_, near, near_uid) = row("near-kat");
    let (_, alg, alg_uid) = row("algorand-vectors");
    let (_, sor, sor_uid) = row("soroban-standalone");
    assert_eq!(sor, scaas_ua::sha256(PASSPHRASE.as_bytes()).to_vec());
    vec![
        chain_profile(
            "solana-local",
            Family::Solana,
            &sol_uid,
            Some(FamilyParams::Solana {
                program: b58(&[0x51; 32]),
                genesis: b58(&sol),
            }),
        ),
        chain_profile(
            "near-local",
            Family::Near,
            &near_uid,
            Some(FamilyParams::Near {
                genesis: b58(&near),
            }),
        ),
        chain_profile(
            "algorand-local",
            Family::Algorand,
            &alg_uid,
            Some(FamilyParams::Algorand { genesis: b64(&alg) }),
        ),
        chain_profile(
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

/// Each family's KAT chain profile opens alone and all four together (four words, four chains).
#[tokio::test]
async fn a_profile_from_its_kat_row_opens() {
    for p in kat_profiles() {
        let k = p.key.clone();
        assert_eq!(open(vec![p]).await, "Ok", "{k}");
    }
    assert_eq!(open(kat_profiles()).await, "Ok");
}

/// The old shapes are refused: the raw identity as the word (Soroban's: the network id, `sha256(passphrase)`), and a chain profile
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
    let p = chain_profile(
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
        chain_profile(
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
        let p = chain_profile(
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
        let p = chain_profile(
            "algorand-local",
            Family::Algorand,
            &auid,
            Some(FamilyParams::Algorand { genesis: g.clone() }),
        );
        assert_eq!(open(vec![p]).await, "Argument", "algorand {g}");
    }
}

/// One word in two chain profiles is refused, whatever the family (the control: each opens alone).
#[tokio::test]
async fn one_word_in_two_profiles_is_refused() {
    let p = kat_profiles().remove(1);
    let mut q = p.clone();
    q.key = "near-other".into();
    assert_eq!(open(vec![q.clone()]).await, "Ok");
    assert_eq!(open(vec![p, q]).await, "Argument");
}

/// Review C-1: an identity is bounded by length before it is decoded. Base58 decoding costs the square of its input, so a
/// megabyte in a genesis field (here 4 MiB of base58, hours when decoded) must be refused by its length (at most 44
/// characters for 32 bytes), not after a decode; Algorand's base64 of 32 bytes is exactly 44 characters. The T7b fields too
/// (review T1-4): Sui's checkpoint digest (base58, at most 44), GRAM's root and file (base64, exactly 44 each), Cosmos's first
/// block (hex, exactly 64). The result is `Argument` either way: what this test checks is that it returns.
#[test]
fn an_oversized_identity_is_refused_before_it_is_decoded() {
    in_time("an identity decoded before its length", oversized);
}

async fn oversized() {
    let (_, _, uid) = row("near-kat");
    for g in ["2".repeat(45), "2".repeat(1 << 22)] {
        let n = g.len();
        let p = chain_profile(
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
        let p = chain_profile(
            "algorand-local",
            Family::Algorand,
            &auid,
            Some(FamilyParams::Algorand { genesis: g }),
        );
        assert_eq!(open(vec![p]).await, "Argument", "algorand, {n} characters");
    }
    // review T1-4: the T7b fields, Sui's `genesis_checkpoint` (base58), GRAM's root and file (base64), Cosmos's `genesis` (hex)
    let (_, _, suid) = row("sui-testnet");
    for g in ["2".repeat(45), "2".repeat(1 << 22)] {
        let n = g.len();
        let p = chain_profile("sui-testnet", Family::Sui, &suid, Some(sui(g)));
        assert_eq!(open(vec![p]).await, "Argument", "sui, {n} characters");
    }
    let (_, t, tuid) = row("ton-testnet");
    for big in ["A".repeat(48), "A".repeat(1 << 20)] {
        let n = big.len();
        for (r, f) in [(big.clone(), b64(&t[32..])), (b64(&t[..32]), big.clone())] {
            let params = FamilyParams::Ton {
                zero_state_root: r,
                zero_state_file: f,
            };
            let p = chain_profile("ton-testnet", Family::Ton, &tuid, Some(params));
            assert_eq!(open(vec![p]).await, "Argument", "ton, {n} characters");
        }
    }
    let (_, _, cuid) = row("cosmos-mainnet");
    for g in ["1".repeat(66), "1".repeat(1 << 20)] {
        let n = g.len();
        let p = chain_profile("c", Family::Cosmos, &cuid, Some(cosmos(g, 5_200_791)));
        assert_eq!(open(vec![p]).await, "Argument", "cosmos, {n} characters");
    }
}

/// T7b: each Sui, Cosmos, Aptos and GRAM chain profile from its KAT row opens, alone and with the T7a four (eight words, eight
/// chains); the hex of a Cosmos first block is read in either case.
#[tokio::test]
async fn a_t7b_profile_from_its_kat_row_opens() {
    for p in kat_profiles_t7b() {
        let k = p.key.clone();
        assert_eq!(open(vec![p]).await, "Ok", "{k}");
    }
    assert_eq!(
        open([kat_profiles(), kat_profiles_t7b()].concat()).await,
        "Ok"
    );
    let (_, c, c_uid) = row("cosmos-mainnet");
    let lower = comet_hex(&c).to_ascii_lowercase();
    let p = chain_profile("c", Family::Cosmos, &c_uid, Some(cosmos(lower, 5_200_791)));
    assert_eq!(open(vec![p]).await, "Ok", "lower-case hex");
}

/// T7b: the old shapes are refused: the raw identity as the word (Sui's digest, Cosmos's first block: 32 bytes each), a
/// chain profile without its params (every GRAM chain profile had none), another identity's word (GRAM's root and file swapped).
#[tokio::test]
async fn the_t7b_old_shapes_are_refused() {
    for (p, name) in kat_profiles_t7b().into_iter().zip([
        "sui-testnet",
        "cosmos-mainnet",
        "aptos-testnet",
        "ton-testnet",
    ]) {
        let id = row(name).1;
        if id.len() == 32 {
            let mut raw = p.clone();
            raw.chain_uid = hex(&id);
            assert_eq!(
                open(vec![raw]).await,
                "Argument",
                "{name}: the raw identity"
            );
        }
        let mut none = p.clone();
        none.family_params = None;
        assert_eq!(open(vec![none]).await, "Argument", "{name}: no params");
    }
    let (_, t, t_uid) = row("ton-testnet");
    let swapped = [&t[32..], &t[..32]].concat();
    let p = chain_profile("ton-testnet", Family::Ton, &t_uid, Some(ton(&swapped)));
    assert_eq!(open(vec![p]).await, "Argument", "root and file swapped");
}

/// The KAT's `aptos-as-32-bytes` row: the chain id zero-padded to 32 bytes gives another word, refused; the one-byte word
/// opens (control).
#[tokio::test]
async fn aptos_as_32_bytes_is_refused() {
    let p = format!(
        "{}/../../smartcontracts/vectors/chainuid/chain_uid.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let kat: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let neg = kat["family"]["negatives"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["mistake"] == "aptos-as-32-bytes")
        .unwrap();
    assert_eq!(
        (neg["family"].as_str(), neg["identity"].as_str()),
        (Some("aptos"), Some("0x04"))
    );
    let wrong = neg["wrongChainUid"].as_str().unwrap();
    let p = chain_profile("aptos-local", Family::Aptos, wrong, Some(aptos(4)));
    assert_eq!(open(vec![p]).await, "Argument");
    let (_, _, uid) = row("aptos-kat");
    let p = chain_profile("aptos-local", Family::Aptos, &uid, Some(aptos(4)));
    assert_eq!(open(vec![p]).await, "Ok", "control");
}

/// T7b: malformed identities are refused: Sui's digest of 31 and 33 bytes and in hex; Cosmos's first block of 31 and 33
/// bytes, with `0x`, in base64; GRAM's root or file of 31 and 33 bytes, in base58.
#[tokio::test]
async fn t7b_malformed_identities_are_refused() {
    let (_, s, uid) = row("sui-testnet");
    for g in [b58(&s[..31]), b58(&[s.as_slice(), &[0]].concat()), hex(&s)] {
        let p = chain_profile("sui-testnet", Family::Sui, &uid, Some(sui(g.clone())));
        assert_eq!(open(vec![p]).await, "Argument", "sui {g}");
    }
    let (_, c, uid) = row("cosmos-mainnet");
    for g in [
        comet_hex(&c[..31]),
        comet_hex(&[c.as_slice(), &[0]].concat()),
        hex(&c),
        b64(&c),
    ] {
        let p = chain_profile(
            "c",
            Family::Cosmos,
            &uid,
            Some(cosmos(g.clone(), 5_200_791)),
        );
        assert_eq!(open(vec![p]).await, "Argument", "cosmos {g}");
    }
    let (_, t, uid) = row("ton-testnet");
    let (root, file) = (&t[..32], &t[32..]);
    for (r, f) in [
        (b64(&root[..31]), b64(file)),
        (b64(root), b64(&[file, &[0]].concat())),
        (b58(root), b64(file)),
        (b64(root), b58(file)),
    ] {
        let params = FamilyParams::Ton {
            zero_state_root: r.clone(),
            zero_state_file: f.clone(),
        };
        let p = chain_profile("ton-testnet", Family::Ton, &uid, Some(params));
        assert_eq!(open(vec![p]).await, "Argument", "ton {r} {f}");
    }
}

/// T7b: a Cosmos `initial_height` of 0 is refused by `fits`; 1 opens (control: the identity and its word unchanged).
#[tokio::test]
async fn a_cosmos_initial_height_of_0_is_refused() {
    let (_, c, uid) = row("cosmos-mainnet");
    let at = |h| chain_profile("c", Family::Cosmos, &uid, Some(cosmos(comet_hex(&c), h)));
    assert_eq!(open(vec![at(0)]).await, "Argument");
    assert_eq!(open(vec![at(1)]).await, "Ok", "control");
}
