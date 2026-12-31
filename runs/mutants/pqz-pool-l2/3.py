# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 3's mutants (plan 2026-12-05-pqz-anonymity-l2), loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with
its helpers in scope (`L`, `forge`, `node`, `RTR`, `PIPE`, `TYPED`). UNAUDITED tooling."""

IFT = "smartcontracts/evm/src/factory/IFactoryToken.sol"
MTB = "smartcontracts/evm/src/metatx/MetaTokenBase.sol"
PCF = "test/v2/PoolConfigField.t.sol"
PSL = "smartcontracts/evm/src/pqz/PqzStateLib.sol"
ZPL = "smartcontracts/evm/src/zether/pool/ZetherPoolLib.sol"
PIL = "smartcontracts/evm/src/pqz/pool/PqzPoolInitLib.sol"
MUTANTS = [
    (
        "cfg-fields-swapped",
        [(IFT, "        PqzPoolConfig pqzPool;\n        ZetherPoolConfig zetherPool;\n", "        ZetherPoolConfig zetherPool;\n        PqzPoolConfig pqzPool;\n")],
        forge(PCF, "test_fieldOrder", "v2"),
        "test_fieldOrder",
    ),
    (
        "cfg-other-kind-unchecked",
        [(MTB, "                    || c.pqzOpening\n                    || c.pqzProofCarry != 0\n                    || !poolsEmpty(c))", "                    || c.pqzOpening\n                    || c.pqzProofCarry != 0\n                    || (poolsEmpty(c) && false))")],
        forge(PCF, "test_poolField_nonEmpty_onKindsWithoutThatDesign_reverts", "v2"),
        "test_poolField_nonEmpty_onKindsWithoutThatDesign_reverts",
    ),
    # requirePoolsUnbuilt (IFactoryToken.sol), which these rows mutated at f11ab507a, has no caller since the pools are built
    # (zether-pool L2 T14 bacf66124, pqz-pool L2 T6 0f68ffadd): each row mutates the check that replaced it, same test
    (
        "cfg-zether-field-read-on-pqz",
        [(PSL, "if (c.zetherPool.mode != 0 || zetherPoolFirstSet(c.zetherPool) != 0) {", "if (zetherPoolFirstSet(c.zetherPool) != 0) {")],
        forge(PCF, "test_zetherPool_mode2_onPqzKind_reverts", "v2"),
        "test_zetherPool_mode2_onPqzKind_reverts",
    ),
    (
        "cfg-pqz-field-read-on-zether",
        [(ZPL, "if (c.pqzPool.mode != 0 || pqzPoolFirstSet(c.pqzPool) != 0) revert", "if (pqzPoolFirstSet(c.pqzPool) != 0) revert")],
        forge(PCF, "test_pqzPool_mode2_onZetherKind_reverts", "v2"),
        "test_pqzPool_mode2_onZetherKind_reverts",
    ),
    # cfg-custom-accepted-off-pqz withdrawn: a PQZ kind's CUSTOM is built since pqz-pool L2 T6 (PqzPoolInitLib._custom, its
    # vectors in test/pqz/pool/PqzPoolCreate.t.sol), so no refusal is left to drop
    (
        "cfg-custom-accepted-off-zether",
        [(ZPL, "            if (address(set) == address(0)) revert IFactoryToken.ConfigFieldForOtherKind(4);\n", "")],
        forge(PCF, "test_ownField_custom_refusedBeforePoolRelease", "v2"),
        "test_ownField_custom_refusedBeforePoolRelease",
    ),
    (
        "cfg-mode-bound-dropped",
        [(PIL, "        if (p.mode > 2) revert IFactoryToken.PoolConfigInvalid(1);\n", "")],
        forge(PCF, "test_ownField_mode3_reverts", "v2"),
        "test_ownField_mode3_reverts",
    ),
    (
        "cfg-mode-bound-dropped-zether",
        [(ZPL, "        if (z.mode > MODE_OFF) revert IFactoryToken.PoolConfigInvalid(1);\n", "")],
        forge(PCF, "test_ownField_mode3_reverts", "v2"),
        "test_ownField_mode3_reverts",
    ),
    (
        "cfg-first-nonzero-skips-last-field",
        [(IFT, "    if (p.maxFee != 0) return 9;\n", "")],
        forge(PCF, "test_ownField_defaultOrOff_nonZeroField_reverts", "v2"),
        "test_ownField_defaultOrOff_nonZeroField_reverts",
    ),
    (
        "node-mode-defaults-to-zero",
        [
            (
                TYPED,
                "                o.get(n)\n                    .ok_or_else(|| anyhow!(\"BAD_PAYLOAD: {p}: missing\"))?,\n                &p,",
                "                o.get(n)\n                    .or_else(|| (n == \"mode\").then(|| &*Box::leak(Box::new(serde_json::json!(0)))))\n"
                "                    .ok_or_else(|| anyhow!(\"BAD_PAYLOAD: {p}: missing\"))?,\n                &p,",
            )
        ],
        node("typed::tests::token_config_without_mode_is_refused"),
        "token_config_without_mode_is_refused",
    ),
]
