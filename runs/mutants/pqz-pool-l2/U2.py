# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task U2's mutants (plan 2026-12-05-pqz-anonymity-l2, Part U; fndsa-precompile FP-16, FP-9's run-time profile), loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope (`L`, `forge`, `node`, ...). The deploy.sh mutant runs the
copy runner's case on the copy as its own run left it (a fresh record: the case runs again). UNAUDITED tooling."""

DB = "smartcontracts/evm/script/DeployBase.sol"
DS = "smartcontracts/scripts/deploy.sh"
UD = "test/ua/UADeploy.t.sol"


def copy_case(case):
    return f'R=$(mktemp) && rm -f "$R" && U2_REC="$R" bash runs/2026-12-05-pqz-pool-l2-U2-copy.sh {case}'


MUTANTS = [
    (
        "dr-flag-ignored",
        [(DB, "            !found || !vm.keyExistsJson(j, f) || !vm.parseJsonBool(j, f),", "            true,")],
        forge(UD, "test_draft_flag_refused_no_registry_tx", "ua"),
        "test_draft_flag_refused_no_registry_tx",
    ),
    (
        "dr-after-registry",
        [
            (DB, "        _refuseDraftProbe(); // FP-16: before any registry transaction\n", ""),
            (
                DB,
                "        _checkGen1Kinds(reg, bls, isHedera, pqz);",
                "        _refuseDraftProbe();\n        _checkGen1Kinds(reg, bls, isHedera, pqz);",
            ),
        ],
        forge(UD, "test_draft_flag_refused_no_registry_tx", "ua"),
        "no registry transaction",
    ),
    (
        "vo-book-ignored",
        [(DB, '            !vm.keyExistsJson(book, ".gen_verify_only[0]"),', "            true,")],
        forge(UD, "test_book_with_gen_verify_only_refused", "ua"),
        "test_book_with_gen_verify_only_refused",
    ),
    (
        "vo-forwards-0142",
        [
            (
                DB,
                '        if (ph != address(0)) {\n            if (!vm.keyExistsJson(book, ".gen_pqz")',
                '        if (false) {\n            if (!vm.keyExistsJson(book, ".gen_pqz")',
            )
        ],
        forge(UD, "test_later_generation_forwards_falcon_and_mldsa", "ua"),
        "0x0142 from the home",
    ),
    (
        "ds-chain-step-with-gen",
        [
            (
                DS,
                '        if [ -z "${UA_GEN_BOOK:-}" ]; then\n            feegate pq-verifiers',
                "        if true; then\n            feegate pq-verifiers",
            )
        ],
        copy_case("stale"),
        "the pq-verifiers step ran",
    ),
    (
        "dp-profile-any-genesis",
        [
            (
                DB,
                '\n                || ChainUid.derive(vm.parseJsonBytes32(j, ".genesisHash"), block.chainid) != uid',
                "",
            )
        ],
        forge(UD, "test_runtime_profile_other_genesis_unused", "ua"),
        "another block-zero hash: not used",
    ),
    (
        "dp-profile-overrides-listed",
        [
            (
                DB,
                "            ) return (j, p, true);\n        }\n        if (!_isTestChain",
                "            ) break;\n        }\n        if (!_isTestChain",
            )
        ],
        forge(UD, "test_runtime_profile_listed_chain_unused", "ua"),
        "a listed chain: its row alone",
    ),
    (
        "dp-profile-on-mainnet",
        [(DB, '        if (!_isTestChain(block.chainid)) return ("", "", false);\n', "")],
        forge(UD, "test_runtime_profile_production_chain_unused", "ua"),
        "a production chain id: not used",
    ),
]
