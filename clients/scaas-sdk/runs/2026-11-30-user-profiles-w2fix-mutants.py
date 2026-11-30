# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""user-profiles wave-2 review, the fix round (the gas rows B-1, B-2, B-3, C-1, X-1; B-5, E-1, F-8, EXTRA (l); C-2): one
mutant per behaviour fix, each killed by its test:
python3 clients/scaas-sdk/runs/2026-11-30-user-profiles-w2fix-mutants.py check | run [name]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib  # noqa: E402

mutants_lib.PREFIX = "2026-11-30-user-profiles-"
mutants_lib.NOT_CODE = [
    ":!clients/scaas-sdk/runs/*-mutants.txt",
    ":!clients/scaas-sdk/runs/2026-11-27-user-profiles-summary.txt",
]

G = "clients/scaas-sdk/src/op/gas.rs"
AC = "clients/scaas-sdk/src/app_core.rs"
CF = "clients/scaas-sdk/src/config.rs"
NE = "clients/scaas-sdk/src/wallet/native_evm.rs"
SU = "clients/scaas-sdk/src/op/submit.rs"
PR = "clients/scaas-profile/src/profile.rs"
SE = "clients/pqchat-core/src/session.rs"
CARGO = "cd clients/scaas-sdk && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2"
ROWS = f"{CARGO} --features app-core --test app_core -- app_rows_follow_the_class_the_counts_and_the_verify_path"
APP = f"{CARGO} --features app-core --test app_core -- prepare_app_call_takes_the_rows_regular_bound"
PROF = (
    "cd clients/scaas-profile && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
    "--features test-hooks --test reseal -- platform_key_left_by_a_reseal_is_removed_at_open"
)
PQC = (
    "cd clients/pqchat-core && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
    "--test session -- chunks_sized_by_the_quote plain_rekey_is_the_parents_number_plus_one"
)


def lib(test):
    return f"{CARGO} --lib -- {test}"


MUTANTS = [
    (
        "B-1: the estimate's excess not added to the regular bound",
        [
            (
                G,
                "                regular: self.regular.saturating_add(more).min(est),\n",
                "                regular: self.regular,\n",
            )
        ],
        APP,
    ),
    (
        "B-1: a registry write's step keeps the table's regular bound",
        [
            (
                G,
                "                regular: self.regular.saturating_add(more).min(est),\n",
                "                regular: self.regular,\n",
            )
        ],
        lib("registry_write_estimate_above_the_rows_raises_the_regular_bound"),
    ),
    (
        "B-2: the second count (wraps) not added",
        [(G, "        g = g.saturating_add(items(&b.per_item_also, reg, op.count)?);\n", "")],
        lib("second_count_adds_its_part"),
    ),
    (
        "B-3: rows for a contract of no recorded class",
        [(AC, "        Ok(self.class.filter(|_| class != 0))\n", "        Ok(self.class)\n")],
        ROWS,
    ),
    (
        "C-1: a count above the measured ones refused, not the estimate",
        [(AC, "            Err(SdkError::GasCountUnknown) => Ok(None),\n", "")],
        ROWS,
    ),
    (
        "X-1: the chain's verify path ignored",
        [
            (
                G,
                "    let cache = (cached && scaas_ua::mldsa_cache::parts(signer) > 0).then_some(CACHE_PATH);\n",
                "    let cache = (false && cached).then_some(CACHE_PATH);\n",
            )
        ],
        ROWS,
    ),
    (
        "X-1: the chain profile's own rows held to the cached path too",
        [
            (
                G,
                "        let v = verify_row(r, signer, registry, cached && !std::ptr::eq(r, chain))?;\n",
                "        let v = verify_row(r, signer, registry, cached)?;\n",
            )
        ],
        f"{CARGO} --features pqz,pqz-set-n2304-kmax4096,app-core --test confidential_pqz -- stale_proof_is_not_terminal",
    ),
    (
        "B-5: a native send's quote not held to the caps at submit",
        [(NE, "                    q.quote.regular_gas,\n", "                    0,\n")],
        APP,
    ),
    (
        "E-1: Limits strings not checked",
        [(CF, "        if digits(&self.max_fee_per_gas) && digits(&self.max_cost) {\n", "        if true {\n")],
        f"{CARGO} --test config -- limits_are_digits_only",
    ),
    (
        "EXTRA (l): a refused self-relay keeps its nonce",
        # only the give-back removed: the block's EXTRA (i) line stays, so the nonce assertion is the one that fails
        [(SU, "        give_back_nonce(sdk, &row);\n", "")],
        lib("sim_refused_is_written_and_followed"),
    ),
    (
        "F-8: the open's failed retry silent",
        [(PR, "                opened.core.event(ProfileEvent::ProfileKeychainStale);\n", "")],
        PROF,
    ),
    (
        "C-2: the flat creation without its signer",
        [(SE, "                Some(&self.signer),\n", "                None,\n")],
        PQC,
    ),
]

PB = "clients/scaas-sdk/src/profile_binding.rs"
FA = "clients/scaas-sdk/ffi/src/api/user_profile.rs"
PT = "clients/scaas-sdk/src/pqchat_tree.rs"
PP = "clients/scaas-sdk/src/op/prepared.rs"
RS = "clients/scaas-profile/src/reseal.rs"
PY = (
    "cd clients/scaas-sdk/bindings/python && python3 -I test_fix_generated.py && bash ../lib.sh uniffi && "
    "../../../../scripts/capped python3 -I test_smoke.py"
)
DART = "cd clients/scaas-sdk/bindings/dart && bash ./run.sh"
RESEAL = (
    "cd clients/scaas-profile && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
    "--features test-hooks --test reseal -- platform_key_left_by_a_reseal_is_removed_at_open"
)
PQC_E2E = (
    "cd clients/pqchat-core && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
    "--features vectors,user-profile --test e2e -- --ignored --test-threads 1 e2e_two_instances_two_profiles"
)
MUTANTS += [
    (
        "C-3: the own chain's counter not advanced (a counter reused)",
        [("clients/pqchat-core/src/chain_state.rs", "                Ok(n + 1)\n", "                Ok(n)\n")],
        PQC_E2E,
    ),
    (
        "EXTRA (i): the refusal's reason not kept",
        [
            (
                SU,
                "        row.refusal = refusal.map(|r| r.chars().take(state::REFUSAL_MAX).collect());\n",
                "        let _ = refusal;\n",
            )
        ],
        lib("sim_refused_is_written_and_followed"),
    ),
    (
        "F-1: UniFFI keychain error read as no item",
        [
            (
                PB,
                "            .get(name.into())\n            .map_err(|_| crate::user_profile::Error::VaultIo)\n",
                "            .get(name.into())\n            .or_else(|_| Ok(None))\n",
            )
        ],
        PY,
        "test_user_profiles_keychain",
    ),
    (
        "F-1: FRB keychain error read as no item",
        [
            (
                FA,
                "            (true, false) => Ok(None),\n            _ => Err(Error::VaultIo),\n",
                "            _ => Ok(None),\n",
            )
        ],
        DART,
        "a foreign keychain through FRB",
    ),
    (
        "B-6: tree plan limits ignore Limits::max_gas",
        [
            (
                PT,
                "            block: limits.max_gas.map_or(block.limit, |m| m.min(block.limit)),\n",
                "            block: block.limit,\n",
            )
        ],
        f"{CARGO} --features app-core,pqchat-records --test app_core -- tree_limits_take_the_app_limits",
    ),
    (
        "EXTRA (k): validUntil past on the SDK's clock, not the chain's",
        [(PP, "            if expires_at <= now ||", "            if expires_at <= sdk.now() ||")],
        lib("valid_until_is_held_to_the_sdk_clock"),
    ),
    (
        "A-2: a re-seal's failed delete silent",
        [(RS, "                core.event(ProfileEvent::ProfileKeychainStale);\n", "")],
        RESEAL,
    ),
    (
        "A-2: the event raised on a successful delete too",
        [
            (
                RS,
                '            if kc.delete(&keychain_name(&info.id, "unlock")).is_err() {\n',
                '            if kc.delete(&keychain_name(&info.id, "unlock")).is_err() || info.id.len() > 0 {\n',
            )
        ],
        RESEAL,
    ),
]

if __name__ == "__main__":
    mutants_lib.main("w2fix", MUTANTS)
