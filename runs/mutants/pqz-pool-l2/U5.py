# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task U5's mutants (plan 2026-12-05-pqz-anonymity-l2, Part U; fndsa-precompile FP-9, FP-11, FP-13), loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. Each runs the Python check that must kill it, no chain.
UNAUDITED tooling."""

VF = "smartcontracts/evm/script/onchain/verifiers.py"
DB = "smartcontracts/evm/script/deploybook.py"
AL = "smartcontracts/evm/script/onchain/mldsaalt.py"
GR = "smartcontracts/evm/script/onchain/gas_rows.py"
EE = "smartcontracts/evm/script/pqz/e2e.py"
SELF = "cd smartcontracts/evm && python3 -I script/onchain/verifiers.py --self-check"
BOOK = "cd smartcontracts/evm && python3 -I script/test_deploybook.py"
MON = "cd smartcontracts/evm && python3 -I script/onchain/test_mldsa_on.py"
E2E = "cd smartcontracts/evm && python3 -I script/pqz/e2e.py --self-test"
PROFILE = "    return PV.profile(chain, block0, env)\n"
CAND = "    c = PV.candidate(prof, j) if flag_on else None\n"

MUTANTS = [
    (
        "mx-by-position",
        [(VF, "        if name in PQ5:  # FP-11", "        if False:  # FP-11")],
        SELF,
        "swapped positions, by name",
    ),
    (
        "sc-one-flag",
        [(DB, '(("MLDSA_PRECOMPILE", mode), ("FNDSA_PRECOMPILE", fndsa))', '(("MLDSA_PRECOMPILE", mode),)')],
        BOOK,
        "set_label_either_flag_other_refused",
    ),
    (
        "alt-one-flag",
        [(AL, ', ("FNDSA_PRECOMPILE", "fndsa_precompile"))', ",)")],
        MON,
        "mldsaalt_flips_both_flags",
    ),
    (
        "gr-no-verifierof",
        [(GR, "    if got.lower() != wrapper.lower():\n", "    if False:\n")],
        MON,
        "crossed_registry_no_gas_row",
    ),
    (
        "e2e-profile-any-genesis",
        [
            (
                EE,
                PROFILE,
                '    block0 = json.loads(env.get("PQ_TEST_PROFILE_JSON") or "{}").get("genesisHash", block0)\n' + PROFILE,
            )
        ],
        E2E,
        "runtime_profile_other_genesis_unused",
    ),
    (
        "e2e-profile-overrides-listed",
        [
            (
                EE,
                PROFILE,
                '    p = json.loads(env.get("PQ_TEST_PROFILE_JSON") or "null")\n'
                + '    if p and int(p["chainId"]) == chain and p["genesisHash"] == block0:\n'
                + "        return p\n"
                + PROFILE,
            )
        ],
        E2E,
        "runtime_profile_listed_chain_unused",
    ),
    (
        "e2e-fixed-addresses",
        [
            (
                EE,
                CAND,
                '    if code(PV.own(j)) not in ("0x", None):\n        return PV.own(j), PV.CAPS[j]\n' + CAND,
            )
        ],
        E2E,
        "unlisted_scaas_address_not_used",
    ),
    (
        "e2e-wrapper-ignored",
        [(EE, "        return at, PV.CAPS[j]\n", "        return None, CAP_ML_CACHE[j]\n")],
        E2E,
        "wrapper_present_precompile_path",
    ),
]
