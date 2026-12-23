# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task C4: `minAmt` under bit 23, the fee floors under bit 33, and what a disabled feature leaves running."""

_CFG = "test/as/confidential/PqzTaxConfig.t.sol"
_TAX = f"{EVM}/src/regulated/ConfTaxLib.sol"
_BASE = f"{EVM}/src/regulated/RegulatedBase.sol"
_USE = "GovernanceUse.use(GovernanceBits.{}, subject, 0);\n        if ({}"


def _t(name, edits, test):
    return (name, edits, forge(_CFG, test), test)


TASKS["C4"] = [
    _t(
        "view-stops-folding-with-feature-23-off",
        [
            (_TAX, 'import {GovernanceUse} from', 'import {GovernanceLib} from "../governance/GovernanceLib.sol";\nimport {GovernanceUse} from'),
            (
                _TAX,
                "if (eta != 0 && block.timestamp >= eta) (value, pending, eta) = (pending, 0, 0);",
                "if (eta != 0 && block.timestamp >= eta && GovernanceLib.$().features & (1 << 23) != 0)"
                " (value, pending, eta) = (pending, 0, 0);",
            ),
        ],
        "test_feature23_off_pendingMatures",
    ),
    _t(
        "minAmt-raise-at-once",
        [(_TAX, "(r.minAmt, r.pendingMinAmt) = (cur, next);", "(r.minAmt, r.pendingMinAmt) = (next, next);")],
        "test_minAmt_raise_waits",
    ),
    _t(
        "minAmt-above-maxShielded",
        [(_TAX, "if (next > maxShielded) revert IConfidentialTax.ConfTaxTermsInvalid();", "maxShielded;")],
        "test_minAmt_aboveMaxShielded_refused",
    ),
    _t(
        "minAmt-by-bit-33",
        [
            (_TAX, _USE.format("TAX", "next > maxShielded"), _USE.format("RELAY_FEE_MIN", "next > maxShielded")),
            (
                _BASE,
                "ConfTaxLib.setMinAmt(minAmt, _confMaxShielded(), FACTORY, _holderOnChain(GovernanceBits.TAX, chainUid_));",
                "ConfTaxLib.setMinAmt("
                "minAmt, _confMaxShielded(), FACTORY, _holderOnChain(GovernanceBits.RELAY_FEE_MIN, chainUid_));",
            ),
        ],
        "test_minAmt_missingRole",
    ),
    _t(
        "both-floors",
        [(_TAX, " || (ratePpm != 0 && floor != 0)", "")],
        "test_feeFloor_bothNonZero_refused",
    ),
    _t(
        "floor-raise-at-once",
        [
            (
                _TAX,
                "(r.feeRateLo, r.feeFloor, r.pendingFeeRateLo, r.pendingFeeFloor) = (rate_, floor_, ratePpm, floor);",
                "(r.feeRateLo, r.feeFloor, r.pendingFeeRateLo, r.pendingFeeFloor) = (ratePpm, floor, ratePpm, floor);",
            )
        ],
        "test_feeFloor_raise_waits",
    ),
    _t(
        "floors-by-bit-23",
        [
            (_TAX, _USE.format("RELAY_FEE_MIN", "ratePpm > PPM"), _USE.format("TAX", "ratePpm > PPM")),
            (
                _BASE,
                "_holderOnChain(GovernanceBits.RELAY_FEE_MIN, chainUid_)",
                "_holderOnChain(GovernanceBits.TAX, chainUid_)",
            ),
        ],
        "test_feeFloor_bit23HolderRefused",
    ),
]
