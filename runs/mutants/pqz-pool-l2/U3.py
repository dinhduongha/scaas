# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task U3's mutants (plan 2026-12-05-pqz-anonymity-l2, Part U; fndsa-precompile FP-9: DeployBase decides each PQ verify
kind from the chain profile), loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. Task U2's
`dp-profile-on-mainnet` runs again here against `test_production_chain_profile_is_solidity`. UNAUDITED tooling."""

DB = "smartcontracts/evm/script/DeployBase.sol"
UD = "test/ua/UADeploy.t.sol"

MUTANTS = [
    (
        "dp-missing-is-solidity",
        [(DB, "        if (listed && block.timestamp >= activation) {", "        if (listed && block.timestamp >= activation && _pqWrapper(j, c, _pqPrecompileCap(j)).code.length != 0) {")],
        forge(UD, "test_wrapper_missing_refused", "ua"),
        "test_wrapper_missing_refused",
    ),
    (
        "dp-activation-ignored",
        [(DB, "        if (listed && block.timestamp >= activation) {", "        if (listed) {")],
        forge(UD, "test_before_activation_is_solidity", "ua"),
        "test_before_activation_is_solidity",
    ),
    (
        "dp-cap-not-in-address",
        [(DB, "        bytes memory args = abi.encode(kind, c, valid, invalid, PqUA.probeGas(kind, cap));", "        bytes memory args = abi.encode(kind, c, valid, invalid, PqUA.probeGas(kind, CAP_FNDSA512 + cap - cap));")],
        forge(UD, "test_lowered_cap_other_address", "ua"),
        "another address",
    ),
    (
        "dp-draft-candidate",
        [(DB, "        if (!vm.keyExistsJson(t, q) || vm.parseJsonAddress(t, string.concat(q, \".address\")) != _pqOwn(j)) {\n            return (address(0), 0, false);\n        }\n        return (_pqOwn(j), vm.parseJsonUint(t, string.concat(q, \".activation\")), true);", "        if (!vm.keyExistsJson(t, q)) {\n            return (address(0), 0, false);\n        }\n        return (vm.parseJsonAddress(t, string.concat(q, \".address\")), vm.parseJsonUint(t, string.concat(q, \".activation\")), true);")],
        forge(UD, "test_draft_address_answering_is_solidity", "ua"),
        "test_draft_address_answering_is_solidity",
    ),
    (
        "dp-keeps-ignored",
        [(DB, "        if (!found || !vm.keyExistsJson(t, keeps) || !vm.parseJsonBool(t, keeps)) return (address(0), 0, false);", "        if (!found) return (address(0), 0, false);")],
        forge(UD, "test_profile_lists_none_or_keeps_none_is_solidity", "ua"),
        "test_profile_lists_none_or_keeps_none_is_solidity",
    ),
    (
        "dp-one-flag",
        [(DB, "            (j < 3 ? mldsaPrecompile : fndsaPrecompile) ? _pqCandidate(j) : (address(0), 0, false);", "            mldsaPrecompile ? _pqCandidate(j) : (address(0), 0, false);")],
        forge(UD, "test_one_flag_off_is_solidity_for_its_kinds", "ua"),
        "test_one_flag_off_is_solidity_for_its_kinds",
    ),
    (
        "dp-profile-on-mainnet",
        [(DB, '        if (!_isTestChain(block.chainid)) return ("", "", false);\n', "")],
        forge(UD, "test_production_chain_profile_is_solidity", "ua"),
        "test_production_chain_profile_is_solidity",
    ),
]
