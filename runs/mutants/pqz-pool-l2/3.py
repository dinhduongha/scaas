# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 3's mutants (plan 2026-12-05-pqz-anonymity-l2), loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with
its helpers in scope (`L`, `forge`, `node`, `RTR`, `PIPE`, `TYPED`). UNAUDITED tooling."""

IFT = "smartcontracts/evm/src/factory/IFactoryToken.sol"
MTB = "smartcontracts/evm/src/metatx/MetaTokenBase.sol"
PCF = "test/v2/PoolConfigField.t.sol"
MUTANTS = [
    (
        "cfg-fields-swapped",
        [(IFT, "        PqzPoolConfig pqzPool;\n        ZetherPoolConfig zetherPool;\n", "        ZetherPoolConfig zetherPool;\n        PqzPoolConfig pqzPool;\n")],
        forge(PCF, "test_fieldOrder", "v2"),
        "test_fieldOrder",
    ),
    (
        "cfg-other-kind-unchecked",
        [(MTB, "                    || c.pqzOpening\n                    || !poolsEmpty(c))", "                    || c.pqzOpening\n                    || (poolsEmpty(c) && false))")],
        forge(PCF, "test_poolField_nonEmpty_onKindsWithoutThatDesign_reverts", "v2"),
        "test_poolField_nonEmpty_onKindsWithoutThatDesign_reverts",
    ),
    (
        "cfg-zether-field-read-on-pqz",
        [(IFT, "(c.pqzPool.mode, pqzPoolFirstSet(c.pqzPool), c.zetherPool.mode, zetherPoolFirstSet(c.zetherPool))", "(c.pqzPool.mode, pqzPoolFirstSet(c.pqzPool), uint8(0), zetherPoolFirstSet(c.zetherPool))")],
        forge(PCF, "test_zetherPool_mode2_onPqzKind_reverts", "v2"),
        "test_zetherPool_mode2_onPqzKind_reverts",
    ),
    (
        "cfg-pqz-field-read-on-zether",
        [(IFT, "(c.zetherPool.mode, zetherPoolFirstSet(c.zetherPool), c.pqzPool.mode, pqzPoolFirstSet(c.pqzPool))", "(c.zetherPool.mode, zetherPoolFirstSet(c.zetherPool), uint8(0), pqzPoolFirstSet(c.pqzPool))")],
        forge(PCF, "test_pqzPool_mode2_onZetherKind_reverts", "v2"),
        "test_pqzPool_mode2_onZetherKind_reverts",
    ),
    (
        "cfg-custom-accepted-off-pqz",
        [(IFT, "    if (ownMode == 1) revert", "    if (ownMode == 1 && !pqz) revert")],
        forge(PCF, "test_ownField_custom_refusedBeforePoolRelease", "v2"),
        "test_ownField_custom_refusedBeforePoolRelease",
    ),
    (
        "cfg-custom-accepted-off-zether",
        [(IFT, "    if (ownMode == 1) revert", "    if (ownMode == 1 && pqz) revert")],
        forge(PCF, "test_ownField_custom_refusedBeforePoolRelease", "v2"),
        "test_ownField_custom_refusedBeforePoolRelease",
    ),
    (
        "cfg-mode-bound-dropped",
        [(IFT, "    if (ownMode > 2) revert IFactoryToken.PoolConfigInvalid(1);\n", "")],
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
