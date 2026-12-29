# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A2's mutants (plan 2026-12-04-public-wraps: PWR-17, the public notice and `_firstVersion`), loaded by
runs/2026-12-04-public-wraps-mutants.py with its helpers in scope (`L`, `forge`, `FAC`, `LIB`). M19's three forms, the
third in its two halves, each killed by a row of test/v2/PublicWrapsNotice.t.sol (spec section 10 test 8). UNAUDITED
tooling."""

NOTICE = "test/v2/PublicWrapsNotice.t.sol"
PUB = "        uint64 publicFrom = usableFrom - noticePeriod + PUBLIC_NOTICE;\n"
MIN = "        if (usableFrom < publicFrom) publicFrom = usableFrom;\n"
FIRST = "        if (_latest[kind] == 0) _firstVersion[kind] = version;\n"
MUTANTS = [
    (
        # M19, first form: 7 days counted from `usableFrom` instead of the publication
        "M19-from-usableFrom",
        [(FAC, PUB, "        uint64 publicFrom = usableFrom + PUBLIC_NOTICE;\n")],
        forge(NOTICE, "test_notice30Days_publicationPlus7Days", "v2"),
        "test_notice30Days_publicationPlus7Days",
    ),
    (
        # M19, second form: `max` for `min`
        "M19-max-for-min",
        [(FAC, MIN, "        if (usableFrom > publicFrom) publicFrom = usableFrom;\n")],
        forge(NOTICE, "test_notice3Days_usableFrom", "v2"),
        "test_notice3Days_usableFrom",
    ),
    (
        # M19, third form: `_firstVersion` overwritten by a later release
        "M19-first-overwritten",
        [(FAC, FIRST, "        _firstVersion[kind] = version;\n")],
        forge(NOTICE, "test_firstVersion_writtenOncePerKind", "v2"),
        "test_firstVersion_writtenOncePerKind",
    ),
    (
        # M19, third form: `_firstVersion` never written
        "M19-first-never-written",
        [(FAC, FIRST, "")],
        forge(NOTICE, "test_firstVersion_higherNumberedFirstStaysFirst", "v2"),
        "test_firstVersion_higherNumberedFirstStaysFirst",
    ),
]
