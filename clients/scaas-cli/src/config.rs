// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Chain profiles and the profile root (CLI-SDK-0017, R17; CLI-UPR-0016). A release build takes the chain profiles compiled into it
//! and no other; a `dev-chain-profiles` build may take `--chain-profiles <file>` and says so on every run. The overlay is
//! withdrawn: its credentials and lowered caps are the profile's settings (`profile set-settings`), which the SDK applies
//! (review E-7). The root is `--data-dir`, else the platform's (spec §5); today's data directory is migrated into "default"
//! once (spec §12).
use crate::{Fail, Globals};
use scaas_rpc::{Class, Policy};
use scaas_sdk::config::{PqzSignerConfig, PqzStoreConfig};
use scaas_sdk::user_profile::{ProfilesConfig, UserProfiles};
use scaas_sdk::{
    ChainProfile, EndpointConfig, Family, FamilyParams, Finality, ListedDex, ListedToken,
};
use serde::Deserialize;
use std::sync::Arc;

/// The release's chain profiles, compiled in (CLI-TUI-0011's first form): `chain-profiles/release.json`.
pub const RELEASE_CHAIN_PROFILES: &str = include_str!("../chain-profiles/release.json");
/// The largest chain profile or settings file (64 KiB).
const FILE_MAX: u64 = 64 * 1024;

/// A file of at most [`FILE_MAX`] bytes, as text.
pub fn read_bounded(path: &str) -> Result<String, Fail> {
    let f = std::fs::File::open(path).map_err(|_| Fail::cli("FileUnreadable", path))?;
    bounded(f, FILE_MAX, path)
}

/// The bytes of the file `path`, at most `max`.
pub fn read_bytes(path: &str, max: u64) -> Result<Vec<u8>, Fail> {
    use std::io::Read;
    let unreadable = |_| Fail::cli("FileUnreadable", path);
    let f = std::fs::File::open(path).map_err(unreadable)?;
    let mut b = vec![];
    f.take(max + 1).read_to_end(&mut b).map_err(unreadable)?;
    match b.len() as u64 > max {
        true => Err(Fail::cli("FileTooLarge", path)),
        false => Ok(b),
    }
}

/// What `r` still holds, at most `max` bytes, as text; `name` for its refusals.
pub fn bounded(r: impl std::io::Read, max: u64, name: &str) -> Result<String, Fail> {
    use std::io::Read;
    let mut s = String::new();
    r.take(max + 1)
        .read_to_string(&mut s)
        .map_err(|_| Fail::cli("FileUnreadable", name))?;
    if s.len() as u64 > max {
        return Err(Fail::cli("FileTooLarge", name));
    }
    Ok(s)
}

/// The largest record given as a file or on stdin: what a command prints at most, a proof in hex among it.
pub const RECORD_MAX: u64 = crate::OUTPUT_MAX as u64;

/// A record's file, of at most [`RECORD_MAX`] bytes, held to the owner as [`private`] says: it may hold a `salt`.
pub fn read_private(path: &str) -> Result<String, Fail> {
    bounded(private(path)?, RECORD_MAX, path)
}

/// The file `path` opened: one that group or others can open is refused before a byte is read, on the opened file.
pub fn private(path: &str) -> Result<std::fs::File, Fail> {
    let f = std::fs::File::open(path).map_err(|_| Fail::cli("FileUnreadable", path))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = f
            .metadata()
            .map_err(|_| Fail::cli("FileUnreadable", path))?;
        if m.permissions().mode() & 0o077 != 0 {
            return Err(Fail::cli(
                "FileUnreadable",
                format!("open to group or others (chmod 600): {path}"),
            ));
        }
    }
    Ok(f)
}

/// Whether something is at `path`, a symlink to nothing included: [`write_new`] would refuse it.
pub fn taken(path: &str) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// `bytes` to a new file `path`, created in one step (`O_CREAT | O_EXCL`, mode `0600`): an existing file or a symlink there is
/// `Argument`, left as it is; the file removed on a failure.
pub fn write_new(path: &str, bytes: &[u8]) -> Result<(), Fail> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => {
            Fail::cli("Argument", format!("a new file is asked for: {path}"))
        }
        _ => Fail::cli("FileUnwritable", path),
    })?;
    if f.write_all(bytes).and_then(|()| f.sync_all()).is_err() {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(Fail::cli("FileUnwritable", path));
    }
    Ok(())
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
    /// the chain's measured gas rows, release data (spec §13.3)
    #[serde(default)]
    gas: scaas_sdk::GasRows,
    #[serde(default)]
    gas_opt_in: Vec<String>,
    max_valid_secs: Option<u64>,
    #[serde(default)]
    verifiers: Vec<Ep>,
    #[serde(default)]
    verifier_policy: Pol,
    /// where the signers of the chain's PQZ verifiers take authenticated requests (PQP-0097)
    #[serde(default)]
    pqz_signers: Vec<PqzSigner>,
    #[serde(default)]
    dexes: Vec<ListedDex>,
    #[serde(default)]
    wrappers: Vec<String>,
    /// a non-EVM family's own data (spec §8.7 rule 2), by its family's name; its fields' forms checked at `Sdk::open`
    family_params: Option<Fam>,
    /// the chain's L1 data fee model (plan T38; T26 B2-1): `"OpStack"` on Base, Celo and OP, `"InEstimate"` on Arbitrum,
    /// `"Linea"` on Linea; absent: none
    #[serde(default)]
    l1_fee: Option<scaas_sdk::L1Fee>,
    /// the kinds the chain cannot carry, disabled by the owner (2026-11-22): UA kind names and `pqz`
    #[serde(default)]
    disabled_kinds: Vec<String>,
    /// whether a read pinned by block hash is trusted (decisions ARCH-POS-0020 (2)): false on Moonbeam and Moonbase; absent: true
    #[serde(default = "yes")]
    pinned_reads: bool,
    /// the Zether pool's release data (ZAP-0078); absent: no pool proof is made on this chain
    zether_pool: Option<PoolRow>,
}

/// [`scaas_sdk::config::ZetherPoolRelease`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PoolRow {
    transcript: Vec<Ep>,
    transcript_sha256: String,
    valid_blocks: Option<Vec<u64>>,
}

/// [`scaas_sdk::PqzSignerConfig`]: a cap left out is the SDK's.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PqzSigner {
    ua: String,
    #[serde(default)]
    endpoints: Vec<Ep>,
    #[serde(default)]
    stores: Vec<PqzStore>,
    sig_max: Option<u32>,
    request_max_secs: Option<u64>,
    valid_max_secs: Option<u64>,
}

/// [`PqzStoreConfig`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PqzStore {
    name: String,
    adapter: String,
    place: String,
}

fn yes() -> bool {
    true
}

/// [`scaas_sdk::FamilyParams`] by name, one family per chain profile.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Fam {
    Cosmos(CosmosFam),
    Aptos(AptosFam),
    Solana(SolanaFam),
    Soroban(SorobanFam),
    Sui(SuiFam),
    Near(GenesisFam),
    Algorand(GenesisFam),
    Ton(TonFam),
}

/// GRAM's zero state, root hash and file hash (base64): the identity `chain_uid` is derived from (NET-ALL-0022).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TonFam {
    zero_state_root: String,
    zero_state_file: String,
}

/// NEAR's genesis hash (base58) or Algorand's (base64): the identity `chain_uid` is derived from (NET-ALL-0022).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GenesisFam {
    genesis: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SuiFam {
    graphql: Vec<Ep>,
    #[serde(default)]
    graphql_policy: Pol,
    genesis_checkpoint: String,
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
    genesis: String,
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
    genesis: String,
    initial_height: u64,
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
            genesis: c.genesis,
            initial_height: c.initial_height,
        },
        Fam::Aptos(a) => FamilyParams::Aptos {
            chain_id: a.chain_id,
            package: a.package,
        },
        Fam::Solana(s) => FamilyParams::Solana {
            program: s.program,
            genesis: s.genesis,
        },
        Fam::Near(n) => FamilyParams::Near { genesis: n.genesis },
        Fam::Algorand(a) => FamilyParams::Algorand { genesis: a.genesis },
        Fam::Soroban(s) => FamilyParams::Soroban {
            passphrase: s.passphrase,
            xlm_sac: s.xlm_sac,
        },
        Fam::Sui(s) => FamilyParams::Sui {
            graphql: eps(s.graphql),
            graphql_policy: pol(s.graphql_policy),
            genesis_checkpoint: s.genesis_checkpoint,
        },
        Fam::Ton(t) => FamilyParams::Ton {
            zero_state_root: t.zero_state_root,
            zero_state_file: t.zero_state_file,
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

/// The chain profiles of a chain profile file's text.
pub fn parse_chain_profiles(text: &str) -> Result<Vec<ChainProfile>, Fail> {
    let p: ChainProfilesFile =
        serde_json::from_str(text).map_err(|e| Fail::cli("ChainProfilesRefused", e.to_string()))?;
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
            pqz_signers: (p.pqz_signers.into_iter())
                .map(|s| PqzSignerConfig {
                    ua: s.ua,
                    endpoints: eps(s.endpoints),
                    stores: (s.stores.into_iter())
                        .map(|x| PqzStoreConfig {
                            name: x.name,
                            adapter: x.adapter,
                            place: x.place,
                        })
                        .collect(),
                    sig_max: s.sig_max,
                    request_max_secs: s.request_max_secs,
                    valid_max_secs: s.valid_max_secs,
                })
                .collect(),
            dexes: p.dexes,
            wrappers: p.wrappers,
            l1_fee: p.l1_fee,
            disabled_kinds: p.disabled_kinds,
            pinned_reads: p.pinned_reads,
            zether_pool: p.zether_pool.map(|z| scaas_sdk::config::ZetherPoolRelease {
                transcript: eps(z.transcript),
                transcript_sha256: z.transcript_sha256,
                valid_blocks: z.valid_blocks,
            }),
            family_params: p.family_params.map(fam),
        })
        .collect())
}

fn home_dir(var: &str, fallback: &str) -> Option<String> {
    std::env::var(var)
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| format!("{h}/{fallback}"))
        })
        .map(|d| format!("{d}/scaas"))
}

/// The development banner, on every run of a `dev-chain-profiles` build.
pub fn banner(g: &Globals) {
    if cfg!(feature = "dev-chain-profiles") {
        let digest = g
            .chain_profiles
            .as_deref()
            .and_then(|p| read_bounded(p).ok())
            .map(|t| {
                use sha2::Digest;
                sha2::Sha256::digest(t.as_bytes())
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            });
        match digest {
            Some(d) => {
                eprintln!("DEVELOPMENT BUILD (dev-chain-profiles): chain profiles from a file, sha256 {d}")
            }
            None => eprintln!("DEVELOPMENT BUILD (dev-chain-profiles): the release chain profiles"),
        }
    }
}

/// The chain profiles: the release's, or a `dev-chain-profiles` build's `--chain-profiles <file>`.
pub fn chain_profiles(g: &Globals) -> Result<Vec<ChainProfile>, Fail> {
    let text = match &g.chain_profiles {
        Some(f) if cfg!(feature = "dev-chain-profiles") => read_bounded(f)?,
        Some(_) => {
            return Err(Fail::cli(
                "ChainProfilesPinned",
                "--chain-profiles exists only in a dev-chain-profiles build",
            ))
        }
        None => RELEASE_CHAIN_PROFILES.to_string(),
    };
    parse_chain_profiles(&text)
}

/// Today's data directory (spec §12, the migration's source): `--data-dir`, else `$XDG_DATA_HOME/scaas`, else
/// `$HOME/.local/share/scaas`, on every OS.
fn legacy_dir(g: &Globals) -> Option<String> {
    g.data_dir
        .clone()
        .or_else(|| home_dir("XDG_DATA_HOME", ".local/share"))
}

/// The profile root (spec §5): `--data-dir`, else the platform's; on Linux and BSD today's data directory.
fn root(g: &Globals) -> Option<String> {
    let home = |rest: &str| std::env::var("HOME").ok().map(|h| format!("{h}/{rest}"));
    match () {
        _ if g.data_dir.is_some() => g.data_dir.clone(),
        _ if cfg!(target_os = "macos") => home("Library/Application Support/scaas"),
        _ if cfg!(windows) => std::env::var("APPDATA").ok().map(|a| format!("{a}\\scaas")),
        _ => legacy_dir(g),
    }
}

/// The profiles of the root (spec §10 "start"): the root checked, the legacy store and its overlay migrated into "default"
/// once; an open never writes `last` (the CLI never follows it, CLI-UPR-0016).
pub async fn profiles(g: &Globals) -> Result<Arc<UserProfiles>, Fail> {
    let root = root(g).ok_or_else(|| Fail::cli("DataDirMissing", "--data-dir"))?;
    let mut c = ProfilesConfig::new(root);
    c.legacy = legacy_dir(g);
    // the overlay belongs to today's default data directory (review E-10, H-9): a `--data-dir` store migrates without it
    c.legacy_overlay = g
        .data_dir
        .is_none()
        .then(|| home_dir("XDG_CONFIG_HOME", ".config"))
        .flatten()
        .map(|d| format!("{d}/overlay.json"));
    c.write_last = false;
    Ok(UserProfiles::new(c).await?)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
    use super::*;
    use scaas_sdk::{Limits, Sdk, SdkConfig};

    const P: &str = r#"{"chain_profiles":[{"key":"local","family":"Evm","chain_id":31337,"chain_uid":"0x0000000000000000000000000000000000000000000000000000000000000001","rpc":[{"url":"http://127.0.0.1:1","label":"a"}],"finality":"Finalized","tx_gas_cap":null,"registry":null,"factory":null,"router":null,"max_valid_secs":null}]}"#;

    fn code<T>(r: Result<T, Fail>) -> &'static str {
        match r {
            Ok(_) => "Ok",
            Err(Fail::Cli(c, _)) => c,
            Err(Fail::Sdk(e)) => e.code(),
        }
    }

    /// A Cosmos and an Aptos chain profile with their family params (the family data a non-EVM read needs, spec §8.7 rule 2).
    fn fam(params: &str, family: &str) -> String {
        format!(
            r#"{{"chain_profiles":[{{"key":"f","family":"{family}","chain_uid":"0x0000000000000000000000000000000000000000000000000000000000000002","rpc":[{{"url":"http://127.0.0.1:1","label":"a"}}],"finality":"Finalized","family_params":{params}}}]}}"#
        )
    }
    /// chain-uid-derived T7b: each identity is `00 … 1f` (GRAM's `00 … 3f`) in its family's form, the KAT's `<family>-kat` row,
    /// whose word the chain profile carries (`*_UID`, NET-ALL-0022).
    const COSMOS: &str = r#"{"cosmos":{"chain_id":"scaas-local-1","rest":[{"url":"http://127.0.0.1:1","label":"r"},{"url":"http://127.0.0.1:2","label":"s"}],"rest_policy":"strict_majority","denom":"uscaas","prefix":"wasm","genesis":"000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F","initial_height":5200791}}"#;
    const COSMOS_UID: &str = "0x19d57737d80658eede8f2d81b8901d1ca799d069093771a3fcf28b645a693971";
    const APTOS_UID: &str = "0xa08463ef2a5c9ee99f3c2d23867b7be0e333c1e5174957a1770eb7542372b67c";
    const SUI_UID: &str = "0xa343d0ecad330c7bf60a0f6d39064b2b07600b1a7e0cb1cc135ce657ba55ccce";
    const TON: &str = r#"{"ton":{"zero_state_root":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","zero_state_file":"ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="}}"#;
    const TON_UID: &str = "0xbdd8641102cc003e3550decbdaafac81e6bdb228934b519a50f3c9a13396e910";
    const APTOS: &str = r#"{"aptos":{"chain_id":4,"package":"0x00000000000000000000000000000000000000000000000000000000000000aa"}}"#;
    /// The genesis hash `00 … 1f` in base58, and its word: chain_uid.json's `solana-kat` row (NET-ALL-0022).
    const SOLANA: &str = r#"{"solana":{"program":"7DYCAhqwQSKqqL1h8V1XmY1BTcMWxrASQYKNMy87jeg3","genesis":"1thX6LZfHDZZKUs92febYZhYRcXddmzfzF2NvTkPNE"}}"#;
    const SOLANA_UID: &str = "0x6e535a2187d121e2de7435660d0362247b9c298a748da5e113f3ead96029ca71";
    const SUI: &str = r#"{"sui":{"graphql":[{"url":"http://127.0.0.1:1","label":"g"},{"url":"http://127.0.0.1:2","label":"h"}],"graphql_policy":"strict_majority","genesis_checkpoint":"1thX6LZfHDZZKUs92febYZhYRcXddmzfzF2NvTkPNE"}}"#;

    /// A chain profile states its finality, the tag or a depth (owner 2026-11-22, ETC dropped, decisions CLI-SDK-0032: no chain without
    /// one): none, or a depth without its number, is `ChainProfilesRefused` (fail closed). Control: the tag and a depth load.
    #[test]
    fn a_profile_without_a_finality_depth_is_refused() {
        assert_eq!(code(parse_chain_profiles(P)), "Ok");
        let depth = P.replace(r#""finality":"Finalized""#, r#""finality":{"Depth":12}"#);
        assert_eq!(code(parse_chain_profiles(&depth)), "Ok");
        for bad in [
            P.replace(r#""finality":"Finalized","#, ""),
            P.replace(r#""finality":"Finalized""#, r#""finality":{"Depth":null}"#),
            P.replace(r#""finality":"Finalized""#, r#""finality":{"depth":null}"#),
        ] {
            assert_eq!(
                code(parse_chain_profiles(&bad)),
                "ChainProfilesRefused",
                "{bad}"
            );
        }
    }

    /// The pool's release row by its named fields; absent: none; an unknown field, or a row without its hash, is refused.
    #[test]
    fn the_pools_release_row_is_read_by_name() {
        let with =
            |row: &str| P.replacen("{\"key\"", &format!("{{\"zether_pool\":{row},\"key\""), 1);
        let row = r#"{"transcript":[{"url":"http://127.0.0.1:1"}],"transcript_sha256":"0xab","valid_blocks":[64,128]}"#;
        let p = parse_chain_profiles(&with(row)).unwrap();
        let z = p[0].zether_pool.as_ref().unwrap();
        assert_eq!(z.transcript[0].url, "http://127.0.0.1:1");
        assert_eq!(z.transcript_sha256, "0xab");
        assert_eq!(z.valid_blocks, Some(vec![64, 128]));
        assert!(parse_chain_profiles(P).unwrap()[0].zether_pool.is_none());
        for bad in [
            row.replace("valid_blocks", "blocks"),
            row.replace(r#","transcript_sha256":"0xab""#, ""),
        ] {
            let r = parse_chain_profiles(&with(&bad));
            assert_eq!(code(r), "ChainProfilesRefused", "{bad}");
        }
    }

    /// PQP-0097: `pqz_signers` is read by name, a cap left out is the SDK's, an unknown key is refused; a chain profile without it opens.
    #[test]
    fn profile_without_signers_opens() {
        assert!(parse_chain_profiles(P).unwrap()[0].pqz_signers.is_empty());
        let with = |caps: &str| {
            let ua = "ab".repeat(32);
            let s = format!(
                r#""pqz_signers":[{{"ua":"0x{ua}","endpoints":[{{"url":"https://v.example","label":"v"}}]{caps}}}],"finality":"Finalized""#
            );
            P.replace(r#""finality":"Finalized""#, &s)
        };
        let p = parse_chain_profiles(&with(r#","valid_max_secs":240"#)).unwrap();
        let s = &p[0].pqz_signers[0];
        assert_eq!(s.endpoints[0].url, "https://v.example");
        assert_eq!(
            (s.sig_max, s.request_max_secs, s.valid_max_secs),
            (None, None, Some(240))
        );
        let bad = with(r#","valid_max":240"#);
        assert_eq!(code(parse_chain_profiles(&bad)), "ChainProfilesRefused");
        // PQP-0143 point 2: a store by its adapter and its place; there is no field a credential's value could stand in
        let store = |more: &str| {
            let s = format!(
                r#","stores":[{{"name":"mail","adapter":"dir","place":"/var/lib/mail"{more}}}]"#
            );
            parse_chain_profiles(&with(&s))
        };
        let p = store("").unwrap();
        let s = &p[0].pqz_signers[0].stores[0];
        assert_eq!(
            (s.name.as_str(), s.adapter.as_str(), s.place.as_str()),
            ("mail", "dir", "/var/lib/mail")
        );
        let bad = store(r#","credential":"s3cret""#);
        assert_eq!(code(bad), "ChainProfilesRefused");
    }

    #[test]
    fn family_params_are_read_by_name() {
        let p = parse_chain_profiles(&fam(COSMOS, "Cosmos")).unwrap();
        match &p[0].family_params {
            Some(scaas_sdk::FamilyParams::Cosmos {
                chain_id,
                rest,
                rest_policy,
                denom,
                prefix,
                genesis,
                initial_height,
            }) => {
                assert_eq!(
                    (chain_id.as_str(), denom.as_str(), prefix.as_str()),
                    ("scaas-local-1", "uscaas", "wasm")
                );
                assert_eq!((&genesis[..4], *initial_height), ("0001", 5_200_791));
                assert_eq!((rest.len(), rest[1].label.as_deref()), (2, Some("s")));
                assert!(matches!(rest_policy, Policy::StrictMajority));
            }
            _ => panic!("no Cosmos params"),
        }
        let p = parse_chain_profiles(&fam(APTOS, "Aptos")).unwrap();
        assert!(matches!(
            &p[0].family_params,
            Some(scaas_sdk::FamilyParams::Aptos { chain_id: 4, package }) if package.ends_with("aa")
        ));
        let p = parse_chain_profiles(&fam(SUI, "Sui")).unwrap();
        assert!(matches!(
            &p[0].family_params,
            Some(scaas_sdk::FamilyParams::Sui { graphql, graphql_policy: Policy::StrictMajority, genesis_checkpoint })
                if graphql.len() == 2 && graphql[1].label.as_deref() == Some("h") && genesis_checkpoint.starts_with("1thX")
        ));
        let p = parse_chain_profiles(&fam(TON, "Ton")).unwrap();
        assert!(matches!(
            &p[0].family_params,
            Some(scaas_sdk::FamilyParams::Ton { zero_state_root, zero_state_file })
                if zero_state_root.starts_with("AAEC") && zero_state_file.starts_with("ICEi")
        ));
        // chain-uid-derived T7a: the identities NET-ALL-0022's word is derived from
        for (params, family, want) in [
            (r#"{"near":{"genesis":"n"}}"#, "Near", "n"),
            (r#"{"algorand":{"genesis":"a"}}"#, "Algorand", "a"),
            (r#"{"solana":{"program":"p","genesis":"s"}}"#, "Solana", "s"),
        ] {
            let p = parse_chain_profiles(&fam(params, family)).unwrap();
            let g = match &p[0].family_params {
                Some(scaas_sdk::FamilyParams::Near { genesis }) => genesis.clone(),
                Some(scaas_sdk::FamilyParams::Algorand { genesis }) => genesis.clone(),
                Some(scaas_sdk::FamilyParams::Solana { program, genesis }) if program == "p" => {
                    genesis.clone()
                }
                _ => panic!("no {family} params"),
            };
            assert_eq!(g, want, "{family}");
        }
        // without the field: none (an EVM chain profile)
        assert!(parse_chain_profiles(P).unwrap()[0].family_params.is_none());
        // an unknown field, an unknown family, two families at once: refused by name, each beside the controls above
        for bad in [
            COSMOS.replace("\"prefix\"", "\"prefix\":\"wasm\",\"extra\""),
            r#"{"solana_x":{}}"#.to_string(),
            format!(
                "{{{},{}}}",
                &COSMOS[1..COSMOS.len() - 1],
                &APTOS[1..APTOS.len() - 1]
            ),
        ] {
            assert_eq!(
                code(parse_chain_profiles(&fam(&bad, "Cosmos"))),
                "ChainProfilesRefused",
                "{bad}"
            );
        }
    }

    /// The CLI's SDK reads the families (their features are on): a Cosmos and an Aptos chain profile reach their endpoints (none
    /// answers here) instead of `FeatureMissing`; params out of their form are `Argument` at `Sdk::open`.
    #[tokio::test(flavor = "multi_thread")]
    async fn family_profiles_open_and_read() {
        for (params, family, uid) in [
            (COSMOS, "Cosmos", COSMOS_UID),
            (APTOS, "Aptos", APTOS_UID),
            (SOLANA, "Solana", SOLANA_UID),
            (SUI, "Sui", SUI_UID),
            (TON, "Ton", TON_UID),
        ] {
            let doc = fam(params, family).replace(&format!("0x{}2", "0".repeat(63)), uid);
            let sdk = open_with(&doc).await.unwrap();
            let id = match family {
                "Solana" => "US517G5965aydkZ46HS38QLi7UQiSojurfbQfKCELFx",
                "Ton" => "0:0000000000000000000000000000000000000000000000000000000000000000",
                _ => "0x0000000000000000000000000000000000000000000000000000000000000003",
            }
            .to_string();
            let r = sdk.wallet().balances(id, "f".into()).await;
            assert_ne!(code(r.map_err(Fail::Sdk)), "FeatureMissing", "{family}");
        }
        // Soroban: the chain profile's chain_uid is the word the passphrase's network id derives (NET-ALL-0022; chain_uid.json's
        // `soroban-standalone` row)
        let pass = "Standalone Network ; February 2017";
        let uid = "be6d1957abfa7943f24a4b1835602b9a3616e783e11995f0ab9d7d5d9791fc9b";
        let sor = fam(
            &format!(r#"{{"soroban":{{"passphrase":"{pass}","xlm_sac":"CCJSG6X7HADWBAWWDQVBUOJJYIMMCTSW7UMWKPJPTZ5GKOBLZ77E4WQA"}}}}"#),
            "Soroban",
        )
        .replace(&"0".repeat(63), "")
        .replace("0x2", &format!("0x{uid}"));
        let sdk = open_with(&sor).await.unwrap();
        let r = sdk
            .wallet()
            .balances(
                "GCJU3TGRU2M7V3DQTULG3A5DPHFPMTQIPAVP22UQW5F55D4ABTF2W7HU".into(),
                "f".into(),
            )
            .await;
        assert_ne!(code(r.map_err(Fail::Sdk)), "FeatureMissing", "Soroban");
        // TON without family params (the old shape): refused (NET-ALL-0022, T7b)
        assert_eq!(code(open_with(&fam("null", "Ton")).await), "Argument");
        let zero = APTOS.replace("\"chain_id\":4", "\"chain_id\":0");
        assert_eq!(code(open_with(&fam(&zero, "Aptos")).await), "Argument");
        // the family named by the params is the chain profile's
        assert_eq!(code(open_with(&fam(APTOS, "Cosmos")).await), "Argument");
        // a Cosmos initial height of 0 (T7b)
        let h0 = COSMOS.replace("5200791", "0");
        let doc = fam(&h0, "Cosmos").replace(&format!("0x{}2", "0".repeat(63)), COSMOS_UID);
        assert_eq!(code(open_with(&doc).await), "Argument");
    }

    async fn open_with(text: &str) -> Result<Arc<Sdk>, Fail> {
        let d = std::env::temp_dir().join(format!(
            "scaas-cli-fam-{}-{}",
            std::process::id(),
            text.len()
        ));
        let store = scaas_sdk::vault::FileStore::new(d.to_string_lossy().into_owned()).unwrap();
        Ok(Sdk::open(SdkConfig {
            chain_profiles: parse_chain_profiles(text)?,
            store,
            authenticator: None,
            rp_id: None,
            runtime: scaas_sdk::RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
            limits: Limits::default(),
            clock: None,
            gas_tables: vec![],
        })
        .await?)
    }
}
