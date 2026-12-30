// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The TUI's files (spec §10, CLI-TUI-0006, CLI-TUI-0012): `$XDG_CONFIG_HOME/scaas/tui.toml` (the session's settings and lower
//! caps) and the endpoint overlay `$XDG_CONFIG_HOME/scaas/endpoints.toml` (named endpoints added to a chain profile, a stronger
//! policy, credentials by file or environment variable name). Every file is bounded (64 KiB) and parsed with unknown fields
//! refused; a refusal names its code and where, never a value from the file (no URL, no credential). UNAUDITED.

use crate::Refused;
use scaas_rpc::{Class, EndpointAuth, Policy, Secret};
use scaas_sdk::{ChainProfile, EndpointConfig, Limits};
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// The largest file the TUI reads (64 KiB).
pub const FILE_MAX: u64 = 64 * 1024;

/// A file of at most [`FILE_MAX`] bytes, as text; `None` when it does not exist.
pub fn read_bounded(path: &Path, what: &'static str) -> Result<Option<String>, Refused> {
    use std::io::Read;
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Refused::new("FileUnreadable", what)),
    };
    let mut s = String::new();
    f.take(FILE_MAX + 1)
        .read_to_string(&mut s)
        .map_err(|_| Refused::new("FileUnreadable", what))?;
    if s.len() as u64 > FILE_MAX {
        return Err(Refused::new("FileTooLarge", what));
    }
    Ok(Some(s))
}

/// `$<var>/scaas`, else `$HOME/<fallback>/scaas`.
pub fn dir(var: &str, fallback: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(fallback)))
        .map(|d| d.join("scaas"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Keymap {
    #[default]
    Basic,
    Vim,
}

/// Lower caps only (CLI-TUI-0012): decimal wei, gas.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Caps {
    pub max_fee_per_gas: Option<String>,
    pub max_gas: Option<u64>,
    pub max_regular_gas: Option<u64>,
    pub max_cost: Option<String>,
}

/// `tui.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TuiConfig {
    /// the idle lock, in seconds (0 refused)
    pub idle_secs: u64,
    pub colour: bool,
    pub ascii: bool,
    /// CLI-TUI-0014: public values by OSC 52, off by default; an explicit `false` holds over a user profile's settings too
    pub clipboard: Option<bool>,
    pub keymap: Keymap,
    pub default_chain_profile: Option<String>,
    pub caps: Caps,
    /// plan T14 part A (owner 2026-11-27): a PqVault instance per chain profile, in place of the factory catalogue's (a test
    /// chain, a private instance); shown as such on every vault screen
    pub pqvault: std::collections::BTreeMap<String, PqVaultInstance>,
}

/// `[pqvault.<chain profile>]`: the instance's address.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqVaultInstance {
    pub contract: String,
}

impl Default for TuiConfig {
    fn default() -> Self {
        TuiConfig {
            idle_secs: 300,
            colour: true,
            ascii: false,
            clipboard: None,
            keymap: Keymap::Basic,
            default_chain_profile: None,
            caps: Caps::default(),
            pqvault: std::collections::BTreeMap::new(),
        }
    }
}

/// The line of a TOML error, never its text (which quotes the file).
fn toml_refused(code: &'static str, file: &str, text: &str, e: &toml::de::Error) -> Refused {
    let line = e.span().map(|s| {
        text.get(..s.start)
            .unwrap_or_default()
            .matches('\n')
            .count()
            + 1
    });
    match line {
        Some(l) => Refused::new(code, format!("{file} line {l}")),
        None => Refused::new(code, file),
    }
}

/// `tui.toml`'s text.
pub fn parse_tui(text: &str) -> Result<TuiConfig, Refused> {
    let c: TuiConfig =
        toml::from_str(text).map_err(|e| toml_refused("ConfigRefused", "tui.toml", text, &e))?;
    if c.idle_secs == 0 {
        return Err(Refused::new("IdleZero", "tui.toml idle_secs"));
    }
    let address = |a: &str| {
        a.strip_prefix("0x")
            .is_some_and(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    if c.pqvault.values().any(|p| !address(&p.contract)) {
        return Err(Refused::new("PqVaultInstanceInvalid", "tui.toml pqvault"));
    }
    Ok(c)
}

fn lower(
    build: &str,
    asked: &Option<String>,
    what: &'static str,
) -> Result<Option<String>, Refused> {
    let Some(a) = asked else { return Ok(None) };
    match (build.parse::<u128>(), a.parse::<u128>()) {
        (Ok(b), Ok(x)) if x <= b => Ok(Some(a.clone())),
        (Ok(_), Ok(_)) => Err(Refused::new("CapRaised", what)),
        _ => Err(Refused::new("CapInvalid", what)),
    }
}

/// The caps of `tui.toml` applied to `limits`: each may lower the build's (`build`), never raise it (`CapRaised`).
pub fn apply_caps(caps: &Caps, build: &Limits, limits: &mut Limits) -> Result<(), Refused> {
    let fee = lower(
        &build.max_fee_per_gas,
        &caps.max_fee_per_gas,
        "max_fee_per_gas",
    )?;
    let cost = lower(&build.max_cost, &caps.max_cost, "max_cost")?;
    let max_gas = lower_gas(build.max_gas, caps.max_gas, "max_gas")?;
    let regular = lower_gas(
        build.max_regular_gas,
        caps.max_regular_gas,
        "max_regular_gas",
    )?;
    // every cap checked before one is applied
    if let Some(v) = fee {
        limits.max_fee_per_gas = v;
    }
    if let Some(v) = cost {
        limits.max_cost = v;
    }
    limits.max_gas = max_gas.or(limits.max_gas);
    limits.max_regular_gas = regular.or(limits.max_regular_gas);
    Ok(())
}

/// A gas cap asked, never above the build's. A build that names none leaves the chain's own (the block gas limit, the chain
/// profile's transaction cap) in force; the SDK takes the lower of that and what is asked, so no value here raises it.
fn lower_gas(
    build: Option<u64>,
    asked: Option<u64>,
    what: &'static str,
) -> Result<Option<u64>, Refused> {
    match (build, asked) {
        (Some(b), Some(a)) if a > b => Err(Refused::new("CapRaised", what)),
        _ => Ok(asked),
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Overlay {
    #[serde(default)]
    chain_profiles: std::collections::BTreeMap<String, OverlayProfile>,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Pol {
    Failover,
    StrictMajority,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct OverlayProfile {
    rpc_policy: Option<Pol>,
    #[serde(default)]
    rpc: Vec<OverlayEndpoint>,
    #[serde(default)]
    gateways: Vec<OverlayEndpoint>,
}

/// How the endpoints screen shows an added endpoint (CLI-TUI-0006): its host, or its label only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Show {
    #[default]
    Host,
    Label,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OverlayEndpoint {
    url: String,
    label: String,
    /// placed first (the endpoints screen shows it as "decides"); else appended
    #[serde(default)]
    first: bool,
    #[serde(default)]
    show: Show,
    credential: Option<Credential>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Bearer,
    Hmac,
    Header(String),
}

/// A credential by the name of a file (preferred) or of an environment variable; never its value.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    kind: Kind,
    file: Option<String>,
    env: Option<String>,
}

/// Which list of a chain profile an added endpoint is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum List {
    Rpc,
    Gateways,
}

/// An endpoint the overlay added, as the endpoints screen shows it (plan T6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Added {
    pub chain_profile: String,
    pub list: List,
    /// its place in the list after the overlay
    pub index: usize,
    pub label: String,
    pub first: bool,
    pub show: Show,
}

fn env_name(n: &str) -> bool {
    let mut b = n.bytes();
    n.len() <= 64
        && b.next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

fn secret_of(c: &Credential) -> Result<Secret, Refused> {
    match (&c.file, &c.env) {
        (Some(f), None) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let m = std::fs::metadata(f).map_err(|_| {
                    Refused::new("CredentialUnreadable", "endpoints.toml credential file")
                })?;
                if m.permissions().mode() & 0o077 != 0 {
                    return Err(Refused::new(
                        "CredentialFileReadable",
                        "endpoints.toml credential file: readable by group or others",
                    ));
                }
            }
            let text =
                read_bounded(Path::new(f), "endpoints.toml credential file")?.ok_or_else(|| {
                    Refused::new("CredentialUnreadable", "endpoints.toml credential file")
                })?;
            Ok(Secret::new(text.trim_end_matches(['\n', '\r'])))
        }
        (None, Some(name)) if env_name(name) => std::env::var(name)
            .map(Secret::new)
            .map_err(|_| Refused::new("CredentialMissing", "endpoints.toml credential env")),
        _ => Err(Refused::new(
            "CredentialForm",
            "endpoints.toml: a credential names one file or one environment variable",
        )),
    }
}

fn endpoint(e: &OverlayEndpoint) -> Result<EndpointConfig, Refused> {
    let auth = match &e.credential {
        None => None,
        Some(c) => {
            let s = secret_of(c)?;
            Some(match &c.kind {
                Kind::Bearer => EndpointAuth::Bearer(s),
                Kind::Hmac => EndpointAuth::Hmac(s),
                Kind::Header(name) => EndpointAuth::Header {
                    name: name.clone(),
                    value: s,
                },
            })
        }
    };
    Ok(EndpointConfig {
        url: e.url.clone(),
        class: Class::Named,
        label: Some(e.label.clone()),
        auth,
    })
}

/// The overlay's endpoints added to `list`: those marked `first` in front, in the overlay's order, the rest appended (Fable
/// U13); each one's place in the list, in the overlay's order.
fn add(list: &mut Vec<EndpointConfig>, eps: &[OverlayEndpoint]) -> Result<Vec<usize>, Refused> {
    let (mut front, mut back) = (Vec::new(), Vec::new());
    for e in eps {
        let c = endpoint(e)?;
        if e.first {
            front.push(c);
        } else {
            back.push(c);
        }
    }
    // the places: the `first` ones from 0, the others after the chain profile's own
    let (k, n) = (front.len(), list.len());
    let (mut f, mut b) = (0, n + k);
    let places = eps
        .iter()
        .map(|e| {
            let slot = if e.first { &mut f } else { &mut b };
            *slot += 1;
            *slot - 1
        })
        .collect();
    list.splice(0..0, front);
    list.extend(back);
    Ok(places)
}

/// Applies `endpoints.toml`'s text to the chain profiles: named endpoints added (first or appended), a stronger policy; refused: a
/// chain profile key the build has not, a weaker policy, a credential value or a credential file readable by others. The SDK then
/// checks the lists themselves at `Sdk::open` (schemes, duplicates, `strict_majority` with one endpoint).
pub fn apply_overlay(
    text: &str,
    chain_profiles: &mut [ChainProfile],
) -> Result<Vec<Added>, Refused> {
    let o: Overlay = toml::from_str(text)
        .map_err(|e| toml_refused("OverlayRefused", "endpoints.toml", text, &e))?;
    let mut added = Vec::new();
    for (key, op) in &o.chain_profiles {
        let p = chain_profiles
            .iter_mut()
            .find(|p| &p.key == key)
            .ok_or_else(|| {
                Refused::new(
                    "OverlayProfileUnknown",
                    "endpoints.toml: a chain profile the build has not",
                )
            })?;
        match (p.rpc_policy, op.rpc_policy) {
            (_, None) | (Policy::Failover, Some(Pol::Failover)) => {}
            (_, Some(Pol::StrictMajority)) => p.rpc_policy = Policy::StrictMajority,
            (Policy::StrictMajority, Some(Pol::Failover)) => {
                return Err(Refused::new("PolicyWeakened", "endpoints.toml rpc_policy"))
            }
        }
        let rpc = add(&mut p.rpc, &op.rpc)?;
        let gateways = add(&mut p.gateways, &op.gateways)?;
        for (list, eps, places) in [
            (List::Rpc, &op.rpc, rpc),
            (List::Gateways, &op.gateways, gateways),
        ] {
            added.extend(eps.iter().zip(places).map(|(e, index)| Added {
                chain_profile: key.clone(),
                list,
                index,
                label: e.label.clone(),
                first: e.first,
                show: e.show,
            }));
        }
    }
    Ok(added)
}
