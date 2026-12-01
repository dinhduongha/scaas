# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""user-profiles wave 2, task W6 mutants: the CLI's profile commands (CLI-UPR-16, spec §13, §17 G12) and the settings applied
at `UserProfile::sdk` (review E-7):
python3 clients/scaas-sdk/runs/2026-11-28-user-profiles-w6-mutants.py check | run [name]"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib  # noqa: E402

mutants_lib.PREFIX = "2026-11-28-user-profiles-"
mutants_lib.NOT_CODE = [
    ":!clients/scaas-sdk/runs/*-mutants.txt",
    ":!clients/scaas-sdk/runs/2026-11-27-user-profiles-summary.txt",
]

MAIN = "clients/scaas-cli/src/main.rs"
CONF = "clients/scaas-cli/src/config.rs"
CALLS = "clients/scaas-cli/src/calls.rs"
ROOT = "clients/scaas-profile/src/profile.rs"
UP = "clients/scaas-sdk/src/user_profile/mod.rs"
APPLY = "clients/scaas-sdk/src/user_profile/apply.rs"
SETTINGS = "clients/scaas-profile/src/settings.rs"
CAP = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
CLI = "cd clients/scaas-cli && " + CAP + "--test cli "
SDK_UP = "cd clients/scaas-sdk && " + CAP + "--features user-profile,test-hooks --test user_profile "
SDK_LIB = "cd clients/scaas-sdk && " + CAP + "--features user-profile,test-hooks --lib user_profile::apply::tests::"
MUTANTS = [
    ("the CLI following the index's last",
     [(MAIN, '        (None, false) => "default".into(),\n',
       '        (None, false) => {\n'
       '            let root = cx.g.data_dir.clone().unwrap_or_default();\n'
       '            let ix: serde_json::Value = serde_json::from_str(\n'
       '                &std::fs::read_to_string(format!("{root}/profiles.json")).unwrap_or_default(),\n'
       '            )\n'
       '            .unwrap_or_default();\n'
       '            let last = ix["last"].as_str().unwrap_or_default().to_string();\n'
       '            let all = cx.profiles.list().await?;\n'
       '            all.into_iter().find(|i| i.id == last).map_or("default".into(), |i| i.name)\n'
       '        }\n')],
     CLI + "cli_never_follows_last"),
    ("write_last true in the CLI",
     [(CONF, "    c.write_last = false;\n", "    c.write_last = true;\n")],
     CLI + "write_last_never"),
    ("ProfileUnknown answered by a passphrase prompt",
     [(MAIN, "        (None, _) => Err(SdkError::ProfileUnknown.into()),\n",
       "        (None, _) => {\n"
       "            cx.secret(\"profile-passphrase\")?;\n"
       "            Err(SdkError::ProfileUnknown.into())\n"
       "        }\n")],
     CLI + "profile_unknown_without_a_prompt"),
    ("one descriptor read for two secrets",
     [(MAIN, "            if !self.read_fds.insert(fd) {\n",
       "            if !self.read_fds.insert(fd) && fd == u32::MAX {\n")],
     CLI + "one_descriptor_per_secret"),
    ("the root's mode not tightened",
     [(ROOT, "            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))\n"
             "                .map_err(|_| Error::ProfileRootUnsafe)?;\n", "")],
     CLI + "root_modes_and_symlink"),
    ("a symlinked root accepted",
     [(ROOT, "    let m = match std::fs::symlink_metadata(root) {\n", "    let m = match std::fs::metadata(root) {\n")],
     CLI + "root_modes_and_symlink"),
    ("the settings not applied at sdk()",
     [(UP, "            apply::apply(\n                &s,\n                &mut chain_profiles,\n                &mut limits,\n                open.core().protected(),\n            )?;\n", "            let _ = &s;\n")],
     SDK_UP + "e7_settings_applied_at_sdk"),
    ("set-settings without the passphrase the open read",
     [(CALLS, "        let p = cx.profile_pass.clone();\n        prof(cx)?.set_settings(s, p).await?;\n",
       "        prof(cx)?.set_settings(s, None).await?;\n")],
     CLI + "set_settings_weakening_takes_the_open_passphrase"),
    ("two visible profiles of one name: the first picked",
     [(MAIN, "        (Some(_), Some(_)) => Err(SdkError::ProfileNameTaken.into()),\n",
       "        (Some(i), Some(_)) => Ok(i),\n")],
     CLI + "two_profiles_one_name_refused"),
    ("delete-locked without the word that the data is lost",
     [(CALLS, "        if !unreadable {\n            return Err(SdkError::ConfirmationMissing.into());\n        }\n", "")],
     CLI + "delete_locked_needs_the_word"),
    ("a group-readable credential file accepted",
     [(APPLY, "                if m.permissions().mode() & 0o077 != 0 {\n",
       "                if m.permissions().mode() & 0o007 != 0 {\n")],
     SDK_LIB + "e7_credential_refusals"),
    ("an unset credential variable read as empty",
     [(APPLY, "        (None, Some(name)) => std::env::var(name)\n            .map(Secret::new)\n"
              "            .map_err(|_| SdkError::Argument),\n",
       "        (None, Some(name)) => Ok(Secret::new(std::env::var(name).unwrap_or_default())),\n")],
     SDK_LIB + "e7_credential_refusals"),
    ("a first endpoint appended, not put first",
     [(APPLY, "            v.splice(0..0, added(true));\n", "            v.extend(added(true));\n")],
     SDK_LIB + "e7_settings_apply_to_chain_profiles"),
    ("max_gas raised above the build's",
     # the anchor moved (2026-11-30, the gas ruling: the build's `max_gas` an `Option`, `None` the block gas limit): the CLI's
     # build names no total cap, so the lib's own test, whose build does, holds the raise
     [(APPLY, "    if let Some(g) = c.max_gas.filter(|g| limits.max_gas.is_none_or(|m| *g < m)) {\n",
       "    if let Some(g) = c.max_gas {\n")],
     SDK_LIB + "e7_settings_apply_to_chain_profiles"),
    # the t22 overlay rows' rules, now the settings' (the overlay withdrawn): unknown fields (a chain_uid, a contract, an
    # endpoint list) refused
    ("the settings' unknown fields ignored",
     [(SETTINGS, "#[serde(deny_unknown_fields)]\npub struct ProfileSettings {\n", "pub struct ProfileSettings {\n")],
     CLI + "set_settings_weakening_takes_the_open_passphrase"),
    ("a cap raised above the build's",
     [(APPLY, "        if let Some(v) = cap.as_ref().filter(|v| below(v, limit)) {\n",
       "        if let Some(v) = cap.as_ref() {\n")],
     SDK_LIB + "e7_settings_apply_to_chain_profiles"),
]

if __name__ == "__main__":
    mutants_lib.main("w6", MUTANTS)
