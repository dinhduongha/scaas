# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task B2 (PFS-0011, PFS-0017): the versions and the public fee of a taxed payment's landing."""

TERMS = f"{EVM}/src/regulated/ConfTaxLib.sol"
ZTAX = f"{EVM}/src/zether/ZetherTaxLib.sol"
PQZ_CORE = f"{EVM}/src/pqz/PqzCore.sol"
EFFECTS = "test/zether/ZetherTaxEffects.t.sol"
LEADS = "test_landingVersions_leadToTheCallsWords"
FEE_WORD = ("test_taxedEntry_publicFee", "the statement's fee word")


def _t(name, old, new, path, expect):
    return (name, [(TERMS, old, new)], forge(path, LEADS), expect)


TASKS["B2"] = [
    _t(
        "the-stored-version-where-the-next-was-in-force",
        "termsVersion = Versions.inForce(c.version, c.eta);",
        "termsVersion = c.version;",
        EFFECTS,
        "the class's number, after a waiting change's time",
    ),
    _t(
        "the-class-number-in-minAmts-place",
        "minAmtVersion = Versions.inForce(r.minAmtVersion, r.minAmtEta);",
        "minAmtVersion = termsVersion;",
        "test/zether/pool/PoolWithdrawTax.t.sol",
        "minAmt's number, before a change",
    ),
    _t(
        "the-floors-number-without-a-fee-leg",
        "if (feeLeg) feeFloorsVersion = ",
        "feeFloorsVersion = ",
        "test/as/confidential/PqzTax.t.sol",
        "the floors' number, without a fee leg",
    ),
    (
        "the-numbers-in-force-at-the-read",
        [
            (
                ZTAX,
                "(e.termsVersion, e.minAmtVersion, e.feeFloorsVersion) = (v.termsVersion, v.minAmtVersion, v.feeFloorsVersion);",
                (
                    "(e.termsVersion, e.minAmtVersion, e.feeFloorsVersion) = ConfTaxLib.versionsNow(o.taxClass, e.feeLeg);\n"
                    "        v;"
                ),
            )
        ],
        forge(EFFECTS, LEADS),
        "the class's number, before a change",
    ),
    (
        "the-flag-without-a-beneficiary",
        [(ZTAX, "if (t.beneficiaryUA != 0) f |= FLAG_PUBLIC_FEE;", "f |= FLAG_PUBLIC_FEE;")],
        forge(EFFECTS, FEE_WORD[0]),
        FEE_WORD[1],
    ),
    (
        "the-fee-without-the-flag",
        [(ZTAX, "if (f & FLAG_PUBLIC_FEE != 0) e.fee = ", "e.fee = ")],
        forge(EFFECTS, FEE_WORD[0]),
        FEE_WORD[1],
    ),
    (
        "the-address-not-in-the-low-bytes",
        [
            (
                PQZ_CORE,
                "        address blob;\n        uint16 termsVersion;",
                "        uint16 termsVersion;\n        address blob;",
            ),
            (PQZ_CORE, "EntryPtr(ptr, 0, 0, 0, 0, false);", "EntryPtr(0, ptr, 0, 0, 0, false);"),
        ],
        forge("test/v2/Layout.t.sol", "test_namespaceRootsAndOffsetsArePinned"),
        "entryPtr[V]",
    ),
]
