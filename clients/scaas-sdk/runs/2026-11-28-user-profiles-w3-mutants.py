# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""user-profiles wave 2, task W3 mutants: the key lock's SDK calls (a pin envelope only, `keystore.prev` rewritten, the held
key dropped at the mark and at a newly marked manifest, `unlock_key` by passphrase only, `KeyLocked`; CLI-UPR-24) and the
platform unlock of a profile (the policy, never on a hidden profile, the all-zero secret, the wrap and its key dropped at a
passphrase change and at disable; CLI-UPR-12, spec §7.6):
python3 clients/scaas-sdk/runs/2026-11-28-user-profiles-w3-mutants.py check | run [name]"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib  # noqa: E402

mutants_lib.PREFIX = "2026-11-28-user-profiles-"
mutants_lib.NOT_CODE = [
    ":!clients/scaas-sdk/runs/*-mutants.txt",
    ":!clients/scaas-sdk/runs/2026-11-27-user-profiles-summary.txt",
]

S = "clients/scaas-sdk/src/vault/seeds.rs"
UL = "clients/scaas-sdk/src/vault/unlock.rs"
OP = "clients/scaas-sdk/src/op/mod.rs"
U = "clients/scaas-sdk/src/user_profile/mod.rs"
R = "clients/scaas-profile/src/reseal.rs"
PL = "clients/scaas-profile/src/platform.rs"
ST = "clients/ua-rs/src/wallet/store.rs"
CAP = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
LIB = "cd clients/scaas-sdk && " + CAP + "--lib vault::tests::"
TS = "cd clients/scaas-sdk && " + CAP + "--features user-profile,test-hooks --test user_profile "
UA = "cd clients/ua-rs && " + CAP + "--test wallet_vault "
MUTANTS = [
    ("the key vault sealed with the seed's PRF envelope",
     [(S, ".prf_params().filter(|_| key_passphrase.is_none()) {", ".prf_params() {")],
     LIB + "kl_import_with_key_passphrase_is_pin_only"),
    ("keystore.prev not rewritten by lock_key_separately",
     [(S, "Ok(_) => sdk.keystore.update(|_| Ok(())).await,", "Ok(ks) => Ok(ks),")],
     LIB + "kl_lock_key_separately_no_plain_vault_in_keystore_or_prev"),
    ("the held key kept at the mark",
     [(S, "                open.wallet.forget_import(ie.network, ie.n)?;\n", "                let _ = ie;\n")],
     LIB + "kl_lock_key_separately_drops_the_held_key"),
    ("unlock_key accepting Unlock::Platform",
     [(UL, "        let Unlock::Passphrase(p) = unlock else {\n            return Err(SdkError::Argument);\n        };",
       "        let Unlock::Passphrase(p) = unlock else {\n            return Ok(());\n        };")],
     LIB + "kl_unlock_key_refuses_passkey_and_platform"),
    ("a key-locked import's refusal not KeyLocked",
     [(OP, "                    true => SdkError::KeyLocked,", "                    true => SdkError::from(e),")],
     LIB + "kl_not_opened_by_seed_unlock"),
    ("B-1's reverse order: a newly marked held import kept",
     [(ST, "            marked.iter().for_each(|e| a.forget_import(e));\n", "            let _ = (&marked, a);\n")],
     UA + "key_lock_reverse_order_drops_the_held_key"),
    ("the policy check removed",
     [(U, "        if !(policy.biometry_current_set && policy.invalidated_by_enrollment) {",
       "        if false {")],
     TS + "g6_policy_checks"),
    ("enable_platform_unlock asks on a hidden profile",
     [(U, "        if info.hidden {\n            return Err(SdkError::Argument);\n        }\n", "")],
     TS + "g6_enable_on_hidden_argument"),
    ("an all-zero platform secret passed on",
     [(U, "    crate::vault::prf::written(&out)?;\n", "")],
     TS + "g6_other_profile_wrap_wrong_and_zero_secret_refused"),
    ("the platform wrap kept at a passphrase change",
     [(R, "            platform: None,\n", "            platform: env.platform.clone(),\n")],
     TS + "g6_hide_change_passphrase_and_raise_drop_the_wrap_and_key"),
    ("the platform key kept at a passphrase change",
     [(R, '            let _ = kc.delete(&keychain_name(&info.id, "unlock"));\n', "            let _ = kc;\n")],
     TS + "g6_hide_change_passphrase_and_raise_drop_the_wrap_and_key"),
    ("the platform key kept at disable",
     [(PL, '            kc.delete(&keychain_name(&info.id, "unlock"))?;\n', "            let _ = kc;\n")],
     TS + "g6_disable_drops_wrap_and_key"),
]

if __name__ == "__main__":
    mutants_lib.main("w3", MUTANTS)
