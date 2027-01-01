// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `tui.toml`, the caps and the endpoint overlay (plan T1; spec §10, CLI-TUI-0006, CLI-TUI-0012).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use scaas_rpc::{EndpointAuth, Policy};
use scaas_sdk::Limits;
use scaas_tui::chain_profiles;
use scaas_tui::config::{
    apply_caps, apply_overlay, parse_tui, read_bounded, Caps, Keymap, FILE_MAX,
};

const P: &str = r#"{"chain_profiles":[{"key":"local","family":"Evm","chain_id":31337,"chain_uid":"0x0000000000000000000000000000000000000000000000000000000000000001","rpc":[{"url":"http://127.0.0.1:1","label":"a"}],"finality":"Finalized","tx_gas_cap":null,"registry":null,"factory":null,"router":null,"max_valid_secs":null}]}"#;

fn code<T: std::fmt::Debug>(r: Result<T, scaas_tui::Refused>) -> &'static str {
    match r {
        Ok(_) => "Ok",
        Err(e) => e.code,
    }
}

#[test]
fn caps_lower_only() {
    // a build that names its gas caps (the SDK's default names none: the chain's own hold, ARCH-POS-0033)
    let build = Limits {
        max_gas: Some(16_777_216),
        max_regular_gas: Some(8_000_001),
        ..Limits::default()
    };
    let up = |s: &str| (s.parse::<u128>().unwrap() + 1).to_string();
    let down = |s: &str| (s.parse::<u128>().unwrap() - 1).to_string();
    let caps = |f: Option<String>, g: Option<u64>, c: Option<String>| Caps {
        max_fee_per_gas: f,
        max_gas: g,
        max_cost: c,
        max_regular_gas: None,
    };
    let regular = |g: u64| Caps {
        max_regular_gas: Some(g),
        ..Caps::default()
    };
    // one above the build's, one cap at a time: refused
    for c in [
        caps(Some(up(&build.max_fee_per_gas)), None, None),
        caps(None, Some(16_777_217), None),
        regular(8_000_002),
        caps(None, None, Some(up(&build.max_cost))),
    ] {
        let mut l = Limits::default();
        assert_eq!(code(apply_caps(&c, &build, &mut l)), "CapRaised", "{c:?}");
        assert_eq!(l, Limits::default(), "{c:?}: changed on a refusal");
    }
    // one below: kept
    let mut l = Limits::default();
    let c = caps(
        Some(down(&build.max_fee_per_gas)),
        Some(16_777_215),
        Some(down(&build.max_cost)),
    );
    assert_eq!(code(apply_caps(&c, &build, &mut l)), "Ok");
    assert_eq!(l.max_fee_per_gas, down(&build.max_fee_per_gas));
    assert_eq!(l.max_gas, Some(16_777_215));
    assert_eq!(code(apply_caps(&regular(8_000_000), &build, &mut l)), "Ok");
    assert_eq!(l.max_regular_gas, Some(8_000_000));
    assert_eq!(l.max_gas, Some(16_777_215), "one cap leaves the other");
    assert_eq!(l.max_cost, down(&build.max_cost));
    // the build's own value: kept; not a number: refused
    let mut l = Limits::default();
    let same = caps(Some(build.max_fee_per_gas.clone()), build.max_gas, None);
    assert_eq!(code(apply_caps(&same, &build, &mut l)), "Ok");
    let bad = caps(None, None, Some("1e18".into()));
    assert_eq!(
        code(apply_caps(&bad, &build, &mut Limits::default())),
        "CapInvalid"
    );
    // through tui.toml
    let t = parse_tui("[caps]\nmax_gas = 99999999999\n").unwrap();
    assert_eq!(
        code(apply_caps(&t.caps, &build, &mut Limits::default())),
        "CapRaised"
    );
    // a build that names no gas cap: the value asked is kept, and the SDK takes the lower of it and the chain's own
    let mut l = Limits::default();
    assert_eq!((l.max_gas, l.max_regular_gas), (None, None));
    assert_eq!(code(apply_caps(&t.caps, &Limits::default(), &mut l)), "Ok");
    assert_eq!(l.max_gas, Some(99_999_999_999));
    assert_eq!(l.max_regular_gas, None);
}

#[cfg(unix)]
#[test]
fn config_refuses() {
    use std::os::unix::fs::PermissionsExt;
    // the control: a valid tui.toml
    let t = parse_tui(
        "idle_secs = 60\ncolour = false\nascii = true\nclipboard = true\nkeymap = \"vim\"\ndefault_chain_profile = \"local\"\n",
    )
    .unwrap();
    assert_eq!(
        (t.idle_secs, t.colour, t.ascii, t.clipboard, t.keymap),
        (Some(60), false, true, true, Keymap::Vim)
    );
    let none = parse_tui("").unwrap();
    let look = scaas_tui::ui::Look {
        colour: false,
        ascii: false,
    };
    let s = scaas_tui::vm::settings::Settings::of(&none, look, &Default::default());
    assert_eq!((s.idle_secs, s.idle_named), (300, false));
    // an unknown field, idle 0
    assert_eq!(
        code(parse_tui("idle_secs = 60\ncolor = true\n")),
        "ConfigRefused"
    );
    assert_eq!(
        parse_tui("idle_secs = 60\ncolor = true\n")
            .unwrap_err()
            .what,
        "tui.toml line 2"
    );
    assert_eq!(code(parse_tui("idle_secs = 0\n")), "IdleZero");
    // over 64 KiB
    let d = tempfile::tempdir().unwrap();
    let big = d.path().join("tui.toml");
    std::fs::write(&big, "#".repeat(FILE_MAX as usize + 1)).unwrap();
    assert_eq!(code(read_bounded(&big, "tui.toml")), "FileTooLarge");
    std::fs::write(&big, "#".repeat(FILE_MAX as usize)).unwrap();
    assert_eq!(code(read_bounded(&big, "tui.toml")), "Ok");

    // the overlay; the control: a valid one adds named endpoints (first in front) and strengthens the policy
    std::env::set_var("SCAAS_TUI_TEST_TOKEN", "t");
    let ok = r#"
[chain_profiles.local]
rpc_policy = "strict_majority"
[[chain_profiles.local.rpc]]
url = "https://rpc.example/x"
label = "mine"
first = true
show = "label"
credential = { kind = "bearer", env = "SCAAS_TUI_TEST_TOKEN" }
[[chain_profiles.local.gateways]]
url = "https://gw.example"
label = "gw"
"#;
    let mut p = chain_profiles::parse(P).unwrap();
    let added = apply_overlay(ok, &mut p).unwrap();
    assert_eq!(added.len(), 2);
    assert_eq!(p[0].rpc.len(), 2);
    assert_eq!(p[0].rpc[0].label.as_deref(), Some("mine"));
    assert!(matches!(p[0].rpc[0].auth, Some(EndpointAuth::Bearer(_))));
    assert_eq!(p[0].rpc_policy, Policy::StrictMajority);
    assert_eq!(p[0].gateways.len(), 1);
    let ov = |s: &str| code(apply_overlay(s, &mut chain_profiles::parse(P).unwrap()));
    let ep = |cred: &str| {
        format!("[[chain_profiles.local.rpc]]\nurl = \"https://rpc.example/x\"\nlabel = \"m\"\ncredential = {cred}\n")
    };
    // a credential value instead of a name
    assert_eq!(
        ov(&ep(r#"{ kind = "bearer", value = "t" }"#)),
        "OverlayRefused"
    );
    assert_eq!(
        ov(&ep(
            r#"{ kind = "bearer", value = "t", env = "SCAAS_TUI_TEST_TOKEN" }"#
        )),
        "OverlayRefused"
    );
    // neither, both, a value where a name goes
    assert_eq!(ov(&ep(r#"{ kind = "bearer" }"#)), "CredentialForm");
    assert_eq!(
        ov(&ep(
            r#"{ kind = "bearer", env = "SCAAS_TUI_TEST_TOKEN", file = "f" }"#
        )),
        "CredentialForm"
    );
    assert_eq!(
        ov(&ep(r#"{ kind = "bearer", env = "Bearer abc.def" }"#)),
        "CredentialForm"
    );
    // a credential file readable by group or others; the control: 0600
    let f = d.path().join("token");
    std::fs::write(&f, "t\n").unwrap();
    let by_file = ep(&format!(
        "{{ kind = \"bearer\", file = \"{}\" }}",
        f.display()
    ));
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(ov(&by_file), "Ok");
    for mode in [0o640, 0o604, 0o620] {
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(ov(&by_file), "CredentialFileReadable", "{mode:o}");
    }
    // what the overlay cannot hold or do
    assert_eq!(ov("[chain_profiles.other]\n"), "OverlayProfileUnknown");
    assert_eq!(
        ov("[chain_profiles.local]\nchain_uid = \"0x00\"\n"),
        "OverlayRefused"
    );
    assert_eq!(
        ov("[chain_profiles.local]\ntokens = []\n"),
        "OverlayRefused"
    );
    let mut sm = chain_profiles::parse(&P.replace(
        r#""finality""#,
        r#""rpc_policy":"strict_majority","finality""#,
    ))
    .unwrap();
    assert_eq!(
        code(apply_overlay(
            "[chain_profiles.local]\nrpc_policy = \"failover\"\n",
            &mut sm
        )),
        "PolicyWeakened"
    );
    // a refusal never quotes the file: no URL in it
    let r = apply_overlay(
        "[[chain_profiles.local.rpc]]\nurl = \"https://secret.example/k=1\"\nlabel = 5\n",
        &mut chain_profiles::parse(P).unwrap(),
    )
    .unwrap_err();
    assert!(!format!("{r:?}").contains("secret.example"), "{r:?}");
}

/// PQP-0097, PQP-0143 point 2: a PQZ signer's endpoints and its stores are read by name, either may be left out, an unknown key is refused.
#[cfg(feature = "pqz")]
#[test]
fn a_pqz_signer_is_read_with_its_stores() {
    let read = |paths: &str| {
        let ua = "ab".repeat(32);
        let signers = format!(r#""pqz_signers":[{{"ua":"0x{ua}"{paths}}}],"finality""#);
        chain_profiles::parse(&P.replace(r#""finality""#, &signers))
    };
    const STORE: &str = r#"{"name":"mail","adapter":"dir","place":"/var/lib/mail"}"#;
    let p = read(&format!(r#","stores":[{STORE}]"#)).unwrap();
    let s = &p[0].pqz_signers[0];
    let x = &s.stores[0];
    assert_eq!(
        (x.name.as_str(), x.adapter.as_str(), x.place.as_str()),
        ("mail", "dir", "/var/lib/mail")
    );
    assert!(s.endpoints.is_empty());
    let p = read(r#","endpoints":[{"url":"https://v.example","label":"v"}]"#).unwrap();
    assert_eq!(p[0].pqz_signers[0].endpoints[0].url, "https://v.example");
    assert!(p[0].pqz_signers[0].stores.is_empty());
    let more = STORE.replace('}', r#","credential":"x"}"#);
    let bad = read(&format!(r#","stores":[{more}]"#));
    assert_eq!(code(bad), "ChainProfilesRefused");
}
