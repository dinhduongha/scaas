# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""user-profiles wave 2, the SDK part of the EIP-8037 gas ruling (owner 2026-11-30): `Limits` holds a regular cap and a total
cap, `ProfileSdkConfig` sets an `Sdk`'s limits, the profile's settings only lower them:
python3 clients/scaas-sdk/runs/2026-11-30-user-profiles-gas-mutants.py check | run [name]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib  # noqa: E402

mutants_lib.PREFIX = "2026-11-30-user-profiles-"
mutants_lib.NOT_CODE = [
    ":!clients/scaas-sdk/runs/*-mutants.txt",
    ":!clients/scaas-sdk/runs/2026-11-27-user-profiles-summary.txt",
]

Q = "clients/scaas-sdk/src/op/quote.rs"
C = "clients/scaas-sdk/src/config.rs"
R = "clients/scaas-sdk/src/account/register.rs"
U = "clients/scaas-sdk/src/user_profile/mod.rs"
CARGO = "cd clients/scaas-sdk && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2"
AC = "clients/scaas-sdk/src/app_core.rs"
# the rows against the estimate moved to `Figure::with_estimate` (wave-2 review B-1): these rows re-anchored there
G = "clients/scaas-sdk/src/op/gas.rs"
SE = "clients/pqchat-core/src/session.rs"
APP = f"{CARGO} --features app-core --test app_core -- prepare_app_call_takes_the_rows_regular_bound"
PQC = (
    "cd clients/pqchat-core && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
    "--features vectors,user-profile --test e2e -- --ignored --test-threads 1 e2e_two_instances"
)


def lib(test):
    return f"{CARGO} --lib -- {test}"


LOWER = lib("limits_lower_the_regular_and_the_total_cap")
HELD = lib("pq_registration_held_to_the_app_limits")
MUTANTS = [
    (
        "the total cap not held (check_cost)",
        [
            (
                Q,
                "    if l.max_gas.is_some_and(|m| gas > m) {\n        return Err(SdkError::GasAboveTxCap);\n",
                "    if false {\n        return Err(SdkError::GasAboveTxCap);\n",
            )
        ],
        LOWER,
    ),
    (
        "the regular cap ignores Limits::max_regular_gas",
        [
            (
                Q,
                "    match (limits.max_regular_gas, chain_profile.tx_gas_cap) {\n",
                "    match (None::<u64>, chain_profile.tx_gas_cap) {\n",
            )
        ],
        LOWER,
    ),
    (
        "the regular cap ignores the chain's cap under a higher Limits::max_regular_gas",
        [(Q, "        (Some(a), Some(b)) => Some(a.min(b)),\n", "        (Some(a), Some(_)) => Some(a),\n")],
        LOWER,
    ),
    (
        "the default total cap back at 2^24",
        [
            (
                C,
                "            max_gas: None,\n            max_regular_gas: None,\n",
                "            max_gas: Some(1 << 24),\n            max_regular_gas: None,\n",
            )
        ],
        lib("default_limits_hold_the_whole_to_the_block_only"),
    ),
    (
        "a registration step's regular cap ignores Limits::max_regular_gas",
        [
            (
                R,
                "            tx: crate::op::quote::regular_cap(&sdk.limits, &chain_profile),\n",
                "            tx: chain_profile.tx_gas_cap,\n",
            )
        ],
        HELD,
    ),
    (
        "a registration step's total cap ignores Limits::max_gas",
        [(R, "            .zip(self.max)\n", "            .zip(None::<u64>)\n")],
        HELD,
    ),
    # controller call 2026-11-30 (owner: no): prepare_app_call's gas rows
    (
        "prepare_app_call ignores the rows",
        [
            (
                AC,
                "            Some(k) => self.app_figure(&chain_profile, &f.name, &o, &data, k)?,\n",
                "            Some(_) => None,\n",
            )
        ],
        APP,
    ),
    (
        "the rows' regular bound replaced by the whole",
        [
            (
                G,
                "        if est <= self.gas {\n            return self;\n",
                "        if est <= self.gas {\n            return Figure::whole(self.gas, self.from);\n",
            )
        ],
        APP,
    ),
    (
        "the gas limit the rows' figure alone, below the estimate",
        [
            (
                G,
                "            gas: est,\n            whole: est,\n",
                "            gas: self.gas,\n            whole: est,\n",
            )
        ],
        APP,
    ),
    (
        "pqchat-core's flat creation without its signer (no rows)",
        [(SE, "                Some(&self.signer),\n", "                None,\n")],
        PQC,
        "e2e_two_instances_two_profiles",
    ),
    (
        "ProfileSdkConfig::limits ignored",
        [
            (
                U,
                "            config.limits.unwrap_or_else(|| self.limits.clone()),\n",
                "            self.limits.clone(),\n",
            )
        ],
        f"{CARGO} --features user-profile,test-hooks --test user_profile -- "
        "profile_sdk_config_limits_lowered_by_the_settings_only",
    ),
]

if __name__ == "__main__":
    mutants_lib.main("gas", MUTANTS)
