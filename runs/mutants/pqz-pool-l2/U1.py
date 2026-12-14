# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task U1's mutants (plan 2026-12-05-pqz-anonymity-l2, Part U; fndsa-precompile FP-6, FP-13 (g)), loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope (`L`, `forge`, `node`, ...). UNAUDITED tooling."""

FN = "smartcontracts/evm/src/ua/FnDsa.sol"
ML = "smartcontracts/evm/src/ua/MlDsa.sol"
PQ = "smartcontracts/evm/src/ua/PqUA.sol"
FV = "test/ua/FnDsaVectors.t.sol"
MT = "test/ua/MlDsa.t.sol"

MUTANTS = [
    (
        "fc-probe-not-exact",
        [(FN, """            if (probeValid.length != len || probeInvalid.length != len) {
                revert UAFndsaProbeLength(probeValid.length, probeInvalid.length, len);
            }
""", "")],
        forge(FV, "test_wrong_probe_length_reverts", "ua"),
        "test_wrong_probe_length_reverts",
    ),
    (
        "fc-fallback-solidity",
        [(FN, "revert UAFndsaProbeFailed(candidate);", "candidate = address(0);")],
        forge(FV, "test_failed_probe_reverts_then_deploys_after_activation", "ua"),
        "test_failed_probe_reverts_then_deploys_after_activation",
    ),
    (
        "mc-fallback-solidity",
        [(ML, "revert UAMldsaProbeFailed(candidate);", "candidate = address(0);")],
        forge(MT, "test_failed_probe_reverts_then_deploys_after_activation", "ua"),
        "test_failed_probe_reverts_then_deploys_after_activation",
    ),
    (
        "fc-split-skipped-precompile",
        [(FN, "            if (keyData.length != _PK || sig.length != _SIG) return false; // the fixed split, before the call\n", "")],
        forge(FV, "test_ua_rows_precompile", "ua"),
        "test_ua_rows_precompile",
    ),
    (
        "fc-callbool-len",
        [(PQ, "ok := and(and(s, eq(returndatasize(), 0x20)), eq(mload(0), 1))", "ok := and(s, eq(mload(0), 1))")],
        forge(FV, "test_precompile_answer_reverting_or_wrong_length_is_false", "ua"),
        "test_precompile_answer_reverting_or_wrong_length_is_false",
    ),
    (
        "fc-probe-gas-unbounded",
        [(PQ, "let ok := staticcall(callGas, target,", "let ok := staticcall(gas(), target,")],
        forge(FV, "test_cap_property", "ua"),
        "test_cap_property",
    ),
    (
        "fc-overhead-zero",
        [(PQ, "        return cap - probeOverhead(kind);", "        return cap;")],
        forge(FV, "test_cap_property", "ua"),
        "test_cap_property",
    ),
    (
        "mc-probe-not-exact",
        [(ML, """            if (probeValid.length != len || probeInvalid.length != len) {
                revert UAMldsaProbeLength(probeValid.length, probeInvalid.length, len);
            }
            if (!PqUA.probe(""", """            if (probeValid.length != len || probeInvalid.length != len) candidate = address(0);
            else if (!PqUA.probe(""")],
        forge(MT, "test_wrong_probe_length_reverts", "ua"),
        "test_wrong_probe_length_reverts",
    ),
]
