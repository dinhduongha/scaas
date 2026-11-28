// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The settings' chain-profile meaning (review E-7; spec §5, CLI-TUI-06, CLI-TUI-12): a profile's [`ProfileSettings`] applied
//! to the chain profiles and the limits its `Sdk` opens with, at [`super::UserProfile::sdk`]. What the CLI's overlay did,
//! moved into the profile. UNAUDITED.
//!
//! - **Endpoints**: a chain profile's named endpoints appended to its list, those marked `first` put before the build's (the
//!   endpoints screen's "decides"); settings of a chain profile this build does not hold select nothing.
//! - **Policy**: `strict_majority` strengthens the chain profile's RPC policy; never weakened.
//! - **Caps**: only lower the build's limits (a value above them changes nothing).
//! - **Credentials**: by reference, a file (refused when group- or world-readable) or an environment variable named in the
//!   settings, never a value; one naming an endpoint label the chain profile does not hold selects nothing; a reference that
//!   cannot be read is `Argument` (fail closed: the `Sdk` does not open).
//! - The default chain profile, the idle lock and the clipboard are the client's (a TUI session); nothing here.
use super::{Caps, CredentialKind, CredentialRef, EndpointList, ProfileSettings};
use crate::{ChainProfile, EndpointConfig, Limits, SdkError};
use scaas_rpc::{Class, EndpointAuth, Policy, Secret};

/// The largest credential file (64 KiB, the CLI overlay's bound).
const FILE_MAX: u64 = 64 * 1024;

/// Applies `s` to `chains` and `limits`.
pub(crate) fn apply(
    s: &ProfileSettings,
    chains: &mut [ChainProfile],
    limits: &mut Limits,
) -> Result<(), SdkError> {
    lower(limits, &s.caps);
    for (key, c) in &s.chains {
        let Some(p) = chains.iter_mut().find(|p| &p.key == key) else {
            continue;
        };
        for list in [
            EndpointList::Rpc,
            EndpointList::Gateways,
            EndpointList::Verifiers,
        ] {
            let added = |first: bool| {
                c.endpoints
                    .iter()
                    .filter(move |e| e.list == list && e.first == first)
                    .map(|e| EndpointConfig {
                        url: e.url.clone(),
                        class: Class::Named,
                        label: Some(e.label.clone()),
                        auth: None,
                    })
            };
            let v = list_of(p, list);
            v.splice(0..0, added(true));
            v.extend(added(false));
        }
        if c.strict_majority {
            p.rpc_policy = Policy::StrictMajority;
        }
        // ponytail: the SDK's limits are one set for every chain, so a chain profile's lowered caps lower them all (the
        // strictest wins, never weaker than asked); a per-chain row in `Limits` when a client needs them apart
        lower(limits, &c.caps);
    }
    for c in &s.credentials {
        let Some(p) = chains.iter_mut().find(|p| p.key == c.chain_profile) else {
            continue;
        };
        let Some(e) = list_of(p, c.list)
            .iter_mut()
            .find(|e| e.label.as_deref() == Some(c.label.as_str()))
        else {
            continue;
        };
        let v = secret_of(c)?;
        e.auth = Some(match &c.kind {
            CredentialKind::Bearer => EndpointAuth::Bearer(v),
            CredentialKind::Hmac => EndpointAuth::Hmac(v),
            CredentialKind::Header(name) => EndpointAuth::Header {
                name: name.clone(),
                value: v,
            },
        });
    }
    Ok(())
}

fn list_of(p: &mut ChainProfile, list: EndpointList) -> &mut Vec<EndpointConfig> {
    match list {
        EndpointList::Rpc => &mut p.rpc,
        EndpointList::Gateways => &mut p.gateways,
        EndpointList::Verifiers => &mut p.verifiers,
    }
}

/// Each cap of `c` below the limit it names replaces it (decimal strings by value).
fn lower(limits: &mut Limits, c: &Caps) {
    let below = |a: &str, b: &str| {
        let n = |v: &str| v.trim_start_matches('0').to_string();
        let (a, b) = (n(a), n(b));
        (a.len(), a) < (b.len(), b)
    };
    for (cap, limit) in [
        (&c.max_fee_per_gas, &mut limits.max_fee_per_gas),
        (&c.max_cost, &mut limits.max_cost),
    ] {
        if let Some(v) = cap.as_ref().filter(|v| below(v, limit)) {
            limit.clone_from(v);
        }
    }
    if let Some(g) = c.max_gas.filter(|g| *g < limits.max_gas) {
        limits.max_gas = g;
    }
}

/// A credential's value from the one file (refused when group- or world-readable) or environment variable it names.
fn secret_of(c: &CredentialRef) -> Result<Secret, SdkError> {
    use std::io::Read;
    match (&c.file, &c.env) {
        (Some(f), None) => {
            let file = std::fs::File::open(f).map_err(|_| SdkError::Argument)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let m = file.metadata().map_err(|_| SdkError::Argument)?;
                if m.permissions().mode() & 0o077 != 0 {
                    return Err(SdkError::Argument);
                }
            }
            let mut v = zeroize::Zeroizing::new(String::new());
            file.take(FILE_MAX + 1)
                .read_to_string(&mut v)
                .map_err(|_| SdkError::Argument)?;
            if v.len() as u64 > FILE_MAX {
                return Err(SdkError::Argument);
            }
            Ok(Secret::new(v.trim_end_matches(['\n', '\r'])))
        }
        (None, Some(name)) => std::env::var(name)
            .map(Secret::new)
            .map_err(|_| SdkError::Argument),
        _ => Err(SdkError::Argument),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
    use super::*;
    use crate::{Family, Finality};
    use scaas_profile::settings::{ChainSettings, Endpoint};

    fn ep(label: &str) -> EndpointConfig {
        EndpointConfig {
            url: format!("https://{label}.example"),
            class: Class::Default,
            label: Some(label.into()),
            auth: None,
        }
    }

    fn chain(key: &str) -> ChainProfile {
        ChainProfile {
            key: key.into(),
            family: Family::Evm,
            chain_id: Some(1),
            chain_uid: format!("0x{}", "01".repeat(32)),
            rpc: vec![ep("a")],
            rpc_policy: Policy::Failover,
            gateways: vec![],
            registry: None,
            factory: None,
            router: None,
            finality: Finality::Finalized,
            tx_gas_cap: None,
            tokens: vec![],
            gas: Default::default(),
            gas_opt_in: vec![],
            max_valid_secs: None,
            verifiers: vec![],
            verifier_policy: Policy::Failover,
            dexes: vec![],
            wrappers: vec![],
            family_params: None,
            l1_fee: None,
            disabled_kinds: vec![],
            pinned_reads: true,
        }
    }

    fn added(list: EndpointList, label: &str, first: bool) -> Endpoint {
        Endpoint {
            list,
            label: label.into(),
            url: format!("https://{label}.example"),
            first,
        }
    }

    fn cred(label: &str, file: Option<String>, env: Option<&str>) -> CredentialRef {
        CredentialRef {
            chain_profile: "c".into(),
            list: EndpointList::Rpc,
            label: label.into(),
            kind: CredentialKind::Bearer,
            file,
            env: env.map(Into::into),
        }
    }

    fn labels(v: &[EndpointConfig]) -> Vec<&str> {
        v.iter().filter_map(|e| e.label.as_deref()).collect()
    }

    /// E-7: endpoints appended (the `first` one before the build's), `strict_majority` the RPC policy, caps only lowered
    /// (global and per chain profile, the strictest kept), credentials by reference; settings of a chain profile this build
    /// does not hold change nothing. Control: empty settings change nothing.
    #[test]
    fn e7_settings_apply_to_chain_profiles() {
        let build = Limits::default();
        let (mut chains, mut l) = (vec![chain("c"), chain("other")], build.clone());
        apply(&ProfileSettings::default(), &mut chains, &mut l).unwrap();
        assert_eq!(labels(&chains[0].rpc), ["a"]);
        assert!(matches!(chains[0].rpc_policy, Policy::Failover));
        assert_eq!((l.max_gas, &l.max_cost), (build.max_gas, &build.max_cost));

        std::env::set_var("SCAAS_E7_TEST_TOKEN", "t");
        let mut s = ProfileSettings::default();
        s.caps.max_gas = Some(1000);
        s.caps.max_cost = Some("99999999999999999999999999".into());
        s.chains.insert(
            "c".into(),
            ChainSettings {
                endpoints: vec![
                    added(EndpointList::Rpc, "b", false),
                    added(EndpointList::Rpc, "f", true),
                    added(EndpointList::Gateways, "g", false),
                    added(EndpointList::Verifiers, "v", true),
                ],
                strict_majority: true,
                caps: Caps {
                    max_fee_per_gas: Some("7".into()),
                    max_gas: Some(5000),
                    max_cost: Some("5".into()),
                },
            },
        );
        s.chains.insert(
            "absent".into(),
            ChainSettings {
                endpoints: vec![added(EndpointList::Rpc, "x", true)],
                strict_majority: true,
                caps: Caps::default(),
            },
        );
        s.credentials = vec![
            cred("a", None, Some("SCAAS_E7_TEST_TOKEN")),
            cred("nowhere", None, Some("SCAAS_E7_TEST_TOKEN")),
        ];
        let (mut chains, mut l) = (vec![chain("c"), chain("other")], build.clone());
        apply(&s, &mut chains, &mut l).unwrap();
        assert_eq!(labels(&chains[0].rpc), ["f", "a", "b"]);
        assert!(matches!(chains[0].rpc[0].class, Class::Named));
        assert_eq!(labels(&chains[0].gateways), ["g"]);
        assert_eq!(labels(&chains[0].verifiers), ["v"]);
        assert!(matches!(chains[0].rpc_policy, Policy::StrictMajority));
        assert!(matches!(
            chains[0].rpc[1].auth,
            Some(EndpointAuth::Bearer(_))
        ));
        assert_eq!(labels(&chains[1].rpc), ["a"], "another chain profile");
        assert!(matches!(chains[1].rpc_policy, Policy::Failover));
        // the strictest of the build, the global and each chain profile's cap; a higher one changes nothing
        assert_eq!(l.max_gas, 1000);
        assert_eq!(l.max_cost, "5");
        assert_eq!(l.max_fee_per_gas, "7");
        let mut high = ProfileSettings::default();
        high.caps.max_gas = Some(build.max_gas + 1);
        high.caps.max_fee_per_gas = Some(format!("{}0", build.max_fee_per_gas));
        let mut l = build.clone();
        apply(&high, &mut [chain("c")], &mut l).unwrap();
        assert_eq!(
            (l.max_gas, &l.max_fee_per_gas),
            (build.max_gas, &build.max_fee_per_gas)
        );
    }

    /// A credential reference that cannot be used is `Argument` (fail closed), each beside the control that applies: an
    /// environment variable not set, a file group- or world-readable, neither or both named.
    #[cfg(unix)]
    #[test]
    fn e7_credential_refusals() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("scaas-e7-cred-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("token");
        std::fs::write(&f, "t\n").unwrap();
        let file = Some(f.to_string_lossy().into_owned());
        let with = |c: CredentialRef| {
            let s = ProfileSettings {
                credentials: vec![c],
                ..Default::default()
            };
            let mut chains = vec![chain("c")];
            apply(&s, &mut chains, &mut Limits::default())
                .map(|()| chains)
                .map_err(|e| e.code())
        };
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let chains = with(cred("a", file.clone(), None)).unwrap();
        match &chains[0].rpc[0].auth {
            Some(EndpointAuth::Bearer(s)) => assert_eq!(s.expose(), "t"),
            _ => panic!("no credential"),
        }
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(with(cred("a", file.clone(), None)).err(), Some("Argument"));
        assert_eq!(
            with(cred("a", None, Some("SCAAS_E7_TEST_UNSET"))).err(),
            Some("Argument")
        );
        std::env::set_var("SCAAS_E7_TEST_SET", "t");
        assert!(with(cred("a", None, Some("SCAAS_E7_TEST_SET"))).is_ok());
        assert_eq!(with(cred("a", None, None)).err(), Some("Argument"));
        assert_eq!(
            with(cred("a", file, Some("SCAAS_E7_TEST_SET"))).err(),
            Some("Argument")
        );
        std::fs::remove_dir_all(&d).unwrap();
    }
}
