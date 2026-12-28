# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task C3 (PFS-0023): the latest reference of each administrative act."""

REG_LIB = f"{EVM}/src/regulated/RegulatedLib.sol"
REFS = "test/as/AdminRefs.t.sol"
END = "(s.ref, s.refAct) = (ref, act);"

TASKS["C3"] = [
    (
        "an-unfreeze-without-its-reference",
        [(REG_LIB, END, "s.refAct = act;")],
        forge(REFS, "test_freezeRecord_latestReference"),
        "an unfreeze: the freeze record's reference",
    ),
    (
        "the-earlier-acts-byte",
        [(REG_LIB, END, "(s.ref, act) = (ref, act);")],
        forge(REFS, "test_freezeRecord_latestReference"),
        "an unfreeze: the freeze record's act",
    ),
    (
        "an-operator-transfer-under-the-receiver",
        [(REG_LIB, "$().operatorRefs[from] = ref;", "$().operatorRefs[to] = ref;")],
        forge(REFS, "test_operatorRefOf_underTheAccountDebited"),
        "under the account debited",
    ),
    (
        "an-exclusion-in-the-next-deposit",
        [
            (
                f"{EVM}/src/pqz/pool/PqzPoolExitLib.sol",
                "(d.excluded, d.excludeRef) = (true, ref);",
                "(d.excluded, l.deposits[depositNo + 1].excludeRef) = (true, ref);",
            )
        ],
        forge("test/pqz/pool/PqzPoolExclude.t.sol", "test_effects_leafInTree"),
        "the reference stands with the flag",
    ),
    (
        "a-zero-reason-written",
        [
            (
                f"{EVM}/src/metatx/WrappedLib.sol",
                "if (reason != 0) L.disableReason = reason;",
                "L.disableReason = reason;",
            )
        ],
        forge("test/v2/Wrapped.t.sol", "test_disableWrap_reasonInState"),
        "no word for none",
    ),
    (
        "an-unpause-without-a-reference",
        [
            (
                REG_LIB,
                "if (ref == 0) revert IRegulatedToken.RefRequired();\n        RegulatedStorage storage r = $();\n        uint64 now_",
                "RegulatedStorage storage r = $();\n        uint64 now_",
            )
        ],
        forge(REFS, "test_zeroReferenceRefused_nothingWritten"),
        "next call did not revert as expected",
    ),
]
