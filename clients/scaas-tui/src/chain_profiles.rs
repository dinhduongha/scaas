// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The chain profiles (CLI-TUI-0011, spec §10). The release's are compiled in (`chain-profiles/release.json`) with the SHA-256
//! `build.rs` computed, and checked against it at start; `--chain-profiles <file>` exists only in a `dev-chain-profiles` build, which then
//! draws a banner with the file's digest on every screen. The schema is the CLI's (`clients/scaas-cli/src/config.rs`
//! `parse_chain_profiles`), an own copy: the TUI does not depend on the CLI crate. Unknown fields are refused. UNAUDITED.

use crate::Refused;
use scaas_rpc::{Class, Policy};
use scaas_sdk::{
    ChainProfile, EndpointConfig, Family, FamilyParams, Finality, ListedDex, ListedToken,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// The release's chain profiles, compiled in.
pub const RELEASE: &str = include_str!("../chain-profiles/release.json");
/// Their SHA-256 at build time (`build.rs`), lower-case hex.
pub const RELEASE_SHA256: &str = env!("SCAAS_TUI_RELEASE_SHA256");

/// SHA-256 of a text, lower-case hex.
pub fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The chain profiles of `text` when its digest is `pinned` (`ChainProfilesDigest` otherwise).
pub fn pinned(text: &str, pinned: &str) -> Result<Vec<ChainProfile>, Refused> {
    if sha256_hex(text) != pinned {
        return Err(Refused::new(
            "ChainProfilesDigest",
            "the chain profiles differ from the build's",
        ));
    }
    parse(text)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChainProfilesFile {
    chain_profiles: Vec<ChainProfileRow>,
}

#[derive(Deserialize, Default, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Pol {
    #[default]
    Failover,
    StrictMajority,
}

#[derive(Deserialize, Default, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Cls {
    #[default]
    Named,
    Default,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ep {
    url: String,
    #[serde(default)]
    class: Cls,
    label: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChainProfileRow {
    key: String,
    family: Family,
    chain_id: Option<u64>,
    chain_uid: String,
    rpc: Vec<Ep>,
    #[serde(default)]
    rpc_policy: Pol,
    #[serde(default)]
    gateways: Vec<Ep>,
    registry: Option<String>,
    factory: Option<String>,
    router: Option<String>,
    finality: Finality,
    tx_gas_cap: Option<u64>,
    #[serde(default)]
    tokens: Vec<ListedToken>,
    #[serde(default)]
    gas: scaas_sdk::GasRows,
    #[serde(default)]
    gas_opt_in: Vec<String>,
    max_valid_secs: Option<u64>,
    #[serde(default)]
    verifiers: Vec<Ep>,
    #[serde(default)]
    verifier_policy: Pol,
    #[serde(default)]
    dexes: Vec<ListedDex>,
    #[serde(default)]
    wrappers: Vec<String>,
    family_params: Option<Fam>,
    #[serde(default)]
    l1_fee: Option<scaas_sdk::L1Fee>,
    #[serde(default)]
    disabled_kinds: Vec<String>,
    #[serde(default = "yes")]
    pinned_reads: bool,
}

fn yes() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Fam {
    Cosmos(CosmosFam),
    Aptos(AptosFam),
    Solana(SolanaFam),
    Soroban(SorobanFam),
    Sui(SuiFam),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SuiFam {
    graphql: Vec<Ep>,
    #[serde(default)]
    graphql_policy: Pol,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SorobanFam {
    passphrase: String,
    xlm_sac: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SolanaFam {
    program: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CosmosFam {
    chain_id: String,
    rest: Vec<Ep>,
    #[serde(default)]
    rest_policy: Pol,
    denom: String,
    prefix: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AptosFam {
    chain_id: u8,
    package: String,
}

fn fam(f: Fam) -> FamilyParams {
    match f {
        Fam::Cosmos(c) => FamilyParams::Cosmos {
            chain_id: c.chain_id,
            rest: eps(c.rest),
            rest_policy: pol(c.rest_policy),
            denom: c.denom,
            prefix: c.prefix,
        },
        Fam::Aptos(a) => FamilyParams::Aptos {
            chain_id: a.chain_id,
            package: a.package,
        },
        Fam::Solana(s) => FamilyParams::Solana { program: s.program },
        Fam::Soroban(s) => FamilyParams::Soroban {
            passphrase: s.passphrase,
            xlm_sac: s.xlm_sac,
        },
        Fam::Sui(s) => FamilyParams::Sui {
            graphql: eps(s.graphql),
            graphql_policy: pol(s.graphql_policy),
        },
    }
}

fn pol(p: Pol) -> Policy {
    match p {
        Pol::Failover => Policy::Failover,
        Pol::StrictMajority => Policy::StrictMajority,
    }
}

fn eps(v: Vec<Ep>) -> Vec<EndpointConfig> {
    v.into_iter()
        .map(|e| EndpointConfig {
            url: e.url,
            class: match e.class {
                Cls::Named => Class::Named,
                Cls::Default => Class::Default,
            },
            label: e.label,
            auth: None,
        })
        .collect()
}

/// The chain profiles of a chain profile file's text (`ChainProfilesRefused` with the line of the first error; no text of the file).
pub fn parse(text: &str) -> Result<Vec<ChainProfile>, Refused> {
    let p: ChainProfilesFile = serde_json::from_str(text)
        .map_err(|e| Refused::new("ChainProfilesRefused", format!("line {}", e.line())))?;
    Ok(p.chain_profiles
        .into_iter()
        .map(|p| ChainProfile {
            key: p.key,
            family: p.family,
            chain_id: p.chain_id,
            chain_uid: p.chain_uid,
            rpc: eps(p.rpc),
            rpc_policy: pol(p.rpc_policy),
            gateways: eps(p.gateways),
            registry: p.registry,
            factory: p.factory,
            router: p.router,
            finality: p.finality,
            tx_gas_cap: p.tx_gas_cap,
            tokens: p.tokens,
            gas: p.gas,
            gas_opt_in: p.gas_opt_in,
            max_valid_secs: p.max_valid_secs,
            verifiers: eps(p.verifiers),
            verifier_policy: pol(p.verifier_policy),
            dexes: p.dexes,
            wrappers: p.wrappers,
            l1_fee: p.l1_fee,
            disabled_kinds: p.disabled_kinds,
            pinned_reads: p.pinned_reads,
            family_params: p.family_params.map(fam),
        })
        .collect())
}
