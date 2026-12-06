# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A1's mutants (plan 2026-12-04-public-wraps: PWR-18, the creation engine and the release checks moved into
OpenFactoryLib), loaded by runs/2026-12-04-public-wraps-mutants.py with its helpers in scope (`L`, `forge`, `FAC`, `LIB`).
UNAUDITED tooling."""

PRE = "test/v2/FactoryPreMove.t.sol"
LAY = "test/v2/Layout.t.sol"
REC = "        ix._rec[c] = Rec(creatorId, contractClass, kind, version, uint64(block.number), uint64(block.timestamp));\n"
IDX = "        _index(ix, c, s.creatorId, s.contractClass, s.kind, s.version);\n"
INIT = "        IFactoryToken(token).initialize(s.creatorId, s.version, initArgs);\n"
EMIT = """        emit IOpenFactory.TokenCreated(
            token,
            s.creatorId,
            IOpenFactory.TokenKind(s.kind),
            s.version,
            s.impl,
            t.features(),
            t.lockedFeatures(),
            us
        );
"""
MUTANTS = [
    (
        # M20, its first form: two members of the index struct swapped (the library writes another map than the one named)
        "M20-members-swapped",
        [(
            LIB,
            "        mapping(bytes32 => mapping(address => address[])) _wrappers;\n"
            "        mapping(address => address[]) _byUnderlying;\n",
            "        mapping(address => address[]) _byUnderlying;\n"
            "        mapping(bytes32 => mapping(address => address[])) _wrappers;\n",
        )],
        forge(LAY, "test_storageLayoutIsPinned", "v2"),
        "test_storageLayoutIsPinned",
    ),
    (
        # M20, its second form: a token's record written after its `initialize` (CTR-GOV-33 G-1)
        "M20-record-after-initialize",
        [
            (LIB, IDX, "        if (s.contractClass != 1) " + IDX.lstrip()),
            (LIB, INIT, INIT + "        _index(ix, token, s.creatorId, s.contractClass, s.kind, s.version);\n"),
        ],
        forge(PRE, "test_preMove_sameBehaviour", "v2"),
        "test_preMove_sameBehaviour",
    ),
    (
        # the record written to a copy in memory: the writes lost
        "PW-A1-1",
        [(LIB, REC, REC.replace("ix._rec[c] = Rec(", "Rec memory lost = Rec("))],
        forge(PRE, "test_preMove_sameBehaviour", "v2"),
        "test_preMove_sameBehaviour",
    ),
    (
        # the library emits `TokenCreated` before `initialize`
        "PW-A1-2",
        [
            (LIB, EMIT, ""),
            (LIB, INIT, EMIT.replace("t.features()", "IGovernance(token).features()")
             .replace("t.lockedFeatures()", "IGovernance(token).lockedFeatures()")
             .replace("            us\n", "            new address[](0)\n") + INIT),
        ],
        forge(PRE, "test_preMove_sameBehaviour", "v2"),
        "test_preMove_sameBehaviour",
    ),
]
