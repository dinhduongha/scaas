// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The settings' chain-profile meaning (review E-7; spec §5, CLI-TUI-0006, CLI-TUI-0012): a profile's [`ProfileSettings`] applied
//! to the chain profiles and the limits its `Sdk` opens with, at [`super::UserProfile::sdk`]. What the CLI's overlay did,
//! moved into the profile. UNAUDITED.
//!
//! - **Unprotected profile** (review H-1, spec §14's root writer): its settings are a plain file, so only what strengthens
//!   applies (lowered caps, `strict_majority`); settings that add an endpoint or name a credential are
//!   `ProfilePassphraseRequired` (they apply once the profile is protected), the `Sdk` not opened.
//! - **Endpoints**: a chain profile's named RPC and gateway endpoints appended to its list, those marked `first` put before the
//!   build's (the endpoints screen's "decides"); no verifier endpoint is added (CLI-TUI-0006, review F-7); settings of a chain
//!   profile this build does not hold select nothing.
//! - **Policy**: `strict_majority` strengthens the chain profile's RPC and verifier policies; never weakened.
//! - **Caps**: only lower the build's limits (a value above them changes nothing).
//! - **Credentials**: by reference, a regular file (refused when group- or world-readable) or an environment variable named in
//!   the settings, never a value; in a chain profile the build holds, the label must name exactly one endpoint of its list
//!   after the merge (review B-4), and an `http://` one only when local: an IP literal in 127.0.0.0/8 or `::1`, or the
//!   literal host `localhost`, as the HTTP client's URL parser reads the host, no DNS lookup (controller 2026-11-28, review
//!   H-1); else `Argument`. A reference that cannot be read is refused (fail closed: the `Sdk` does not open) by its own code
//!   (review B-3, plan W7): `CredentialMissing` (the environment variable is not set), `CredentialFileReadable` (the file is not a
//!   regular file, cannot be read, is above 64 KiB or is group- or world-readable); neither or both named `Argument`.
//! - The default chain profile, the idle lock and the clipboard are the client's (a TUI session); nothing here.
use super::{Caps, CredentialKind, CredentialRef, EndpointList, ProfileSettings};
use crate::{ChainProfile, EndpointConfig, Limits, SdkError};
use scaas_rpc::{Class, EndpointAuth, Policy, Secret};

/// The largest credential file (64 KiB, the CLI overlay's bound).
const FILE_MAX: u64 = 64 * 1024;

/// Applies `s` to `chains` and `limits`; `protected`: the profile's (its settings sealed).
pub(crate) fn apply(
    s: &ProfileSettings,
    chains: &mut [ChainProfile],
    limits: &mut Limits,
    protected: bool,
) -> Result<(), SdkError> {
    // review E-1: the app's limits held to the caps' own rule (1 to 78 ASCII digits) before a cap is compared with them as text
    limits.check()?;
    let weakens = !s.credentials.is_empty() || s.chains.values().any(|c| !c.endpoints.is_empty());
    if !protected && weakens {
        return Err(SdkError::ProfilePassphraseRequired);
    }
    lower(limits, &s.caps);
    for (key, c) in &s.chains {
        let Some(p) = chains.iter_mut().find(|p| &p.key == key) else {
            continue;
        };
        for list in [EndpointList::Rpc, EndpointList::Gateways] {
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
            p.verifier_policy = Policy::StrictMajority;
        }
        // ponytail: the SDK's limits are one set for every chain, so a chain profile's lowered caps lower them all (the
        // strictest wins, never weaker than asked); a per-chain row in `Limits` when a client needs them apart
        lower(limits, &c.caps);
    }
    for c in &s.credentials {
        let Some(p) = chains.iter_mut().find(|p| p.key == c.chain_profile) else {
            continue;
        };
        let mut named = list_of(p, c.list)
            .iter_mut()
            .filter(|e| e.label.as_deref() == Some(c.label.as_str()));
        let (Some(e), None) = (named.next(), named.next()) else {
            return Err(SdkError::Argument);
        };
        if !takes_credential(&e.url) {
            return Err(SdkError::Argument);
        }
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
    // `None` is the block gas limit (ARCH-POS-0033): a value is held to the block too, so it never raises
    if let Some(g) = c.max_gas.filter(|g| limits.max_gas.is_none_or(|m| *g < m)) {
        limits.max_gas = Some(g);
    }
}

/// Whether an endpoint at `url` may carry a credential: `https://`, or `http://` to a local host (an IP literal in
/// 127.0.0.0/8 or `::1`, or `localhost`), the host as the HTTP client's parser reads it.
fn takes_credential(url: &str) -> bool {
    let Ok(e) = scaas_rpc::Endpoint::named(url) else {
        return false;
    };
    let u = e.url();
    match (u.scheme(), u.host_str()) {
        ("https", _) => true,
        ("http", Some("localhost")) => true,
        ("http", Some(h)) => h
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback()),
        _ => false,
    }
}

/// A credential's value from the one file (refused when group- or world-readable) or environment variable it names.
fn secret_of(c: &CredentialRef) -> Result<Secret, SdkError> {
    use std::io::Read;
    const UNREADABLE: SdkError = SdkError::CredentialFileReadable;
    match (&c.file, &c.env) {
        (Some(f), None) => {
            // review B-8: a FIFO or device would block the open (under the `sdk` mutex): a regular file only, before the open
            // and again on the opened file
            // ponytail: no `O_NONBLOCK` (no libc in the SDK), so a FIFO swapped in between the two checks still blocks (the
            // path's directory writer's denial); `O_NONBLOCK` through libc if that residual matters
            if !std::fs::metadata(f).is_ok_and(|m| m.is_file()) {
                return Err(UNREADABLE);
            }
            let file = std::fs::File::open(f).map_err(|_| UNREADABLE)?;
            let m = file.metadata().map_err(|_| UNREADABLE)?;
            if !m.is_file() {
                return Err(UNREADABLE);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if m.permissions().mode() & 0o077 != 0 {
                    return Err(UNREADABLE);
                }
            }
            // review G-6 (c): the whole bound allocated once, so the read never reallocates (no unwiped copy left)
            let mut v = zeroize::Zeroizing::new(String::with_capacity(FILE_MAX as usize + 1));
            file.take(FILE_MAX + 1)
                .read_to_string(&mut v)
                .map_err(|_| UNREADABLE)?;
            if v.len() as u64 > FILE_MAX {
                return Err(UNREADABLE);
            }
            Ok(Secret::new(v.trim_end_matches(['\n', '\r'])))
        }
        (None, Some(name)) => std::env::var(name)
            .map(Secret::new)
            .map_err(|_| SdkError::CredentialMissing),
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
            #[cfg(feature = "pqz")]
            pqz_signers: vec![],
            dexes: vec![],
            wrappers: vec![],
            family_params: None,
            l1_fee: None,
            disabled_kinds: vec![],
            pinned_reads: true,
            #[cfg(feature = "zether-anon")]
            zether_pool: None,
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
        // an app's own total cap (ARCH-POS-0033: the default `None` is the block gas limit, lowered by any value below)
        let build = Limits {
            max_gas: Some(1 << 24),
            ..Limits::default()
        };
        let (mut chains, mut l) = (vec![chain("c"), chain("other")], build.clone());
        apply(&ProfileSettings::default(), &mut chains, &mut l, true).unwrap();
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
        s.credentials = vec![cred("a", None, Some("SCAAS_E7_TEST_TOKEN"))];
        let (mut chains, mut l) = (vec![chain("c"), chain("other")], build.clone());
        apply(&s, &mut chains, &mut l, true).unwrap();
        assert_eq!(labels(&chains[0].rpc), ["f", "a", "b"]);
        assert!(matches!(chains[0].rpc[0].class, Class::Named));
        assert_eq!(labels(&chains[0].gateways), ["g"]);
        // review F-7: no verifier endpoint is added (CLI-TUI-0006), and `strict_majority` covers the verifiers too
        assert!(labels(&chains[0].verifiers).is_empty());
        assert!(matches!(chains[0].rpc_policy, Policy::StrictMajority));
        assert!(matches!(chains[0].verifier_policy, Policy::StrictMajority));
        assert!(matches!(
            chains[0].rpc[1].auth,
            Some(EndpointAuth::Bearer(_))
        ));
        assert_eq!(labels(&chains[1].rpc), ["a"], "another chain profile");
        assert!(matches!(chains[1].rpc_policy, Policy::Failover));
        // the strictest of the build, the global and each chain profile's cap; a higher one changes nothing
        assert_eq!(l.max_gas, Some(1000));
        assert_eq!(l.max_cost, "5");
        assert_eq!(l.max_fee_per_gas, "7");
        let mut high = ProfileSettings::default();
        high.caps.max_gas = Some((1 << 24) + 1);
        high.caps.max_fee_per_gas = Some(format!("{}0", build.max_fee_per_gas));
        let mut l = build.clone();
        apply(&high, &mut [chain("c")], &mut l, true).unwrap();
        assert_eq!(
            (l.max_gas, &l.max_fee_per_gas),
            (build.max_gas, &build.max_fee_per_gas)
        );
    }

    /// A credential reference that cannot be used is refused (fail closed), each beside the control that applies: an
    /// environment variable not set `CredentialMissing`, a file group- or world-readable or missing `CredentialFileReadable`
    /// (review B-3), neither or both named `Argument`.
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
            apply(&s, &mut chains, &mut Limits::default(), true)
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
        assert_eq!(
            with(cred("a", file.clone(), None)).err(),
            Some("CredentialFileReadable")
        );
        let gone = Some(d.join("none").to_string_lossy().into_owned());
        assert_eq!(
            with(cred("a", gone, None)).err(),
            Some("CredentialFileReadable")
        );
        assert_eq!(
            with(cred("a", None, Some("SCAAS_E7_TEST_UNSET"))).err(),
            Some("CredentialMissing")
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

    fn with_rpc(urls: &[(&str, &str)]) -> Vec<ChainProfile> {
        let mut c = chain("c");
        c.rpc = urls
            .iter()
            .map(|(label, url)| EndpointConfig {
                url: (*url).into(),
                class: Class::Default,
                label: Some((*label).into()),
                auth: None,
            })
            .collect();
        vec![c]
    }

    fn cred_on(chains: &mut [ChainProfile], label: &str) -> Result<(), &'static str> {
        std::env::set_var("SCAAS_B4_TEST_TOKEN", "t");
        let s = ProfileSettings {
            credentials: vec![cred(label, None, Some("SCAAS_B4_TEST_TOKEN"))],
            ..Default::default()
        };
        apply(&s, chains, &mut Limits::default(), true).map_err(|e| e.code())
    }

    /// Review E-1 (the path it named; E-1-open): an app limit written with `_` is refused before a profile's cap is compared
    /// with it as text, so the cap `9999` never replaces `1_000` (which `Sdk::open` would then take as digits). Control: the
    /// limit in digits keeps the lower of the two.
    #[test]
    fn e1_app_limits_checked_before_a_cap_is_compared() {
        let s = ProfileSettings {
            caps: scaas_profile::settings::Caps {
                max_cost: Some("9999".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut l = Limits {
            max_cost: "1_000".into(),
            ..Limits::default()
        };
        let r = apply(&s, &mut [chain("c")], &mut l, true).map_err(|e| e.code());
        assert_eq!((r, l.max_cost.as_str()), (Err("Argument"), "1_000"));
        let mut l = Limits {
            max_cost: "1000".into(),
            ..Limits::default()
        };
        apply(&s, &mut [chain("c")], &mut l, true).unwrap();
        assert_eq!(l.max_cost, "1000", "control");
    }

    /// Review B-4 = H-1 (second form): a credential's label must name exactly one endpoint of its list in a chain profile the
    /// build holds, after the settings' endpoints are merged: two (a settings endpoint marked `first` with the build's label)
    /// or none is `Argument`, nothing attached. Control: exactly one attaches.
    #[test]
    fn b4_credential_label_names_one_endpoint() {
        let two = with_rpc(&[("a", "https://other.example"), ("a", "https://a.example")]);
        assert_eq!(cred_on(&mut two.clone(), "a"), Err("Argument"), "two");
        assert_eq!(cred_on(&mut two.clone(), "b"), Err("Argument"), "none");
        let mut one = with_rpc(&[("a", "https://a.example"), ("b", "https://b.example")]);
        assert_eq!(cred_on(&mut one, "a"), Ok(()));
        assert!(one[0].rpc[0].auth.is_some() && one[0].rpc[1].auth.is_none());
        // the settings' own endpoint with the build's label, put first: two endpoints named "a"
        let s = ProfileSettings {
            chains: [(
                "c".to_string(),
                ChainSettings {
                    endpoints: vec![added(EndpointList::Rpc, "a", true)],
                    ..ChainSettings::default()
                },
            )]
            .into(),
            credentials: vec![cred("a", None, Some("SCAAS_B4_TEST_TOKEN"))],
            ..Default::default()
        };
        let mut chains = with_rpc(&[("a", "https://a.example")]);
        let r = apply(&s, &mut chains, &mut Limits::default(), true).map_err(|e| e.code());
        assert_eq!(
            r,
            Err("Argument"),
            "a planted first endpoint with the label"
        );
    }

    /// Controller 2026-11-28 call 2 (review H-1): a credential never goes to an `http://` endpoint unless it is local: an IP
    /// literal in 127.0.0.0/8 or `::1`, or the literal host `localhost` (no DNS lookup decides it); `https://` takes one. The
    /// host is the one the HTTP client's URL parser reads (a backslash ends the authority).
    #[test]
    fn h1_credential_to_http_only_when_local() {
        for url in [
            "http://127.0.0.1:8545",
            "http://127.9.8.7/rpc",
            "http://[::1]:8545",
            "http://localhost:8545/",
            "https://rpc.example",
        ] {
            assert_eq!(cred_on(&mut with_rpc(&[("a", url)]), "a"), Ok(()), "{url}");
        }
        for url in [
            "http://rpc.example",
            "http://localhost.rpc.example",
            "http://127.0.0.1.rpc.example",
            "http://128.0.0.1",
            "http://[::2]",
            "http://10.0.0.1",
            "http://rpc.example\\@localhost/",
            "ftp://localhost",
        ] {
            assert_eq!(
                cred_on(&mut with_rpc(&[("a", url)]), "a"),
                Err("Argument"),
                "{url}"
            );
        }
    }

    /// Review H-1 (lib side of `h1_unprotected_settings_apply_only_what_strengthens`): on an unprotected profile settings
    /// holding an endpoint or a credential are `ProfilePassphraseRequired`, nothing changed; lowered caps and
    /// `strict_majority` alone apply. Control: the same endpoint settings on a protected profile apply.
    #[test]
    fn h1_unprotected_applies_only_what_strengthens() {
        let mut strong = ProfileSettings::default();
        strong.caps.max_gas = Some(1000);
        strong.chains.insert(
            "c".into(),
            ChainSettings {
                strict_majority: true,
                ..ChainSettings::default()
            },
        );
        let mut ep = strong.clone();
        ep.chains.get_mut("c").unwrap().endpoints = vec![added(EndpointList::Rpc, "x", false)];
        let mut cr = strong.clone();
        cr.credentials = vec![cred("a", None, Some("SCAAS_B4_TEST_TOKEN"))];
        std::env::set_var("SCAAS_B4_TEST_TOKEN", "t");
        for (what, s) in [("an endpoint", &ep), ("a credential", &cr)] {
            let (mut chains, mut l) = (vec![chain("c")], Limits::default());
            let r = apply(s, &mut chains, &mut l, false).map_err(|e| e.code());
            assert_eq!(r, Err("ProfilePassphraseRequired"), "{what}");
            assert!(
                apply(s, &mut [chain("c")], &mut Limits::default(), true).is_ok(),
                "{what}: protected"
            );
        }
        let (mut chains, mut l) = (vec![chain("c")], Limits::default());
        apply(&strong, &mut chains, &mut l, false).unwrap();
        assert_eq!(l.max_gas, Some(1000), "below the default's block gas limit");
        assert!(matches!(chains[0].rpc_policy, Policy::StrictMajority));
    }

    /// Review B-8: a credential path that is not a regular file (a FIFO at 0600) is refused (`CredentialFileReadable`, review
    /// B-3) at once, never
    /// blocking the open; the control is `e7_credential_refusals`' regular file.
    #[cfg(unix)]
    #[test]
    fn b8_credential_fifo_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("scaas-b8-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("token");
        let made = std::process::Command::new("mkfifo")
            .arg(&f)
            .status()
            .unwrap();
        assert!(made.success());
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let file = Some(f.to_string_lossy().into_owned());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let s = ProfileSettings {
                credentials: vec![cred("a", file, None)],
                ..Default::default()
            };
            let r =
                apply(&s, &mut [chain("c")], &mut Limits::default(), true).map_err(|e| e.code());
            let _ = tx.send(r);
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(10));
        // unblock a stuck open so the thread ends
        if got.is_err() {
            let _ = std::fs::OpenOptions::new().write(true).open(&f);
        }
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(
            got,
            Ok(Err("CredentialFileReadable")),
            "refused, not blocked"
        );
    }
}
