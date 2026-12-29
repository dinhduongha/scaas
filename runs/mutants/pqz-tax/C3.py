# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task C3: the tax classes: what waits, what clears, which ids exist, which parameters a mode takes."""

_CFG = "test/as/confidential/PqzTaxConfig.t.sol"
_TAX = f"{EVM}/src/regulated/ConfTaxLib.sol"


def _class_mutant(name, old, new, test):
    return (name, [(_TAX, old, new)], forge(_CFG, test), test)


TASKS["C3"] = [
    _class_mutant(
        "tightening-at-once",
        "(c.terms, c.pending) = (cur, next);",
        "(c.terms, c.pending) = (next, next);",
        "test_class_tighten_waits",
    ),
    _class_mutant(
        "relaxation-keeps-the-pending",
        "(c.terms, c.pending) = (next, none);",
        "(c.terms, eta) = (next, c.eta);",
        "test_class_relax_atOnce_clearsPending",
    ),
    _class_mutant(
        "retired-id-accepted",
        "if (_retired(c)) revert IConfidentialTax.ConfTaxClassRetired(id);\n        IConfidentialTax.TaxTerms memory next",
        "IConfidentialTax.TaxTerms memory next",
        "test_class_retiredIdNeverReused",
    ),
    _class_mutant(
        "seventeenth-id-accepted",
        "MAX_TAX_CLASSES = 16;",
        "MAX_TAX_CLASSES = 17;",
        "test_class_seventeenth_refused",
    ),
    _class_mutant(
        "unused-parameter-ignored",
        "ok = p.rateMinPpm <= PPM && p.rateMaxPpm == 0 && !p.capped && p.floor == 0;",
        "ok = p.rateMinPpm <= PPM && !p.capped && p.floor == 0;",
        "test_class_unusedParam_refused",
    ),
    _class_mutant(
        "matured-pending-not-folded",
        "else if (block.timestamp >= eta) (t, eta) = (c.pending, 0);",
        "else if (block.timestamp >= eta) (t, eta) = (c.terms, 0);",
        "test_class_maturedPendingFolds",
    ),
    # the controller's rulings of 2026-12-23: the words alone decide; the mode is stored with them; a second call restarts
    _class_mutant(
        "mode-change-counts-as-tightening",
        "            next.taxRateLo <= cur.taxRateLo && ",
        "            next.mode == cur.mode && next.taxRateLo <= cur.taxRateLo && ",
        "test_class_modeChange_showsEachMode",
    ),
    _class_mutant(
        "second-retirement-keeps-the-time",
        "uint64 at = uint64(block.timestamp) + IOpenFactory(factory).noticePeriod();",
        "uint64 at = previous != 0 ? previous : uint64(block.timestamp) + IOpenFactory(factory).noticePeriod();",
        "test_class_retire_again_restarts",
    ),
]
