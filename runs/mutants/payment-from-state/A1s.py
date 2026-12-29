# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task A1s (PFS-0008): the payer, the amount and the block of a Zether shield."""

SHIELD_LIB = f"{EVM}/src/zether/ZetherLib.sol"
SHIELD_LAYER = f"{EVM}/src/zether/ZetherLayer.sol"
SHIELD_FILE = "test/zether/ZetherShieldRecord.t.sol"
BLOCK = "uint256 landed = block.number <= type(uint40).max ? block.number : 0;"


def _s(name, old, new, test, expect, path=SHIELD_LIB):
    return (name, [(path, old, new)], forge(SHIELD_FILE, test), expect)


TASKS["A1s"] = [
    _s(
        "the-block-cut",
        BLOCK,
        "uint256 landed = uint40(block.number);",
        "test_shieldRecord_blockBound",
        "the block",
    ),
    _s(
        "a-shield-refused-for-its-block",
        BLOCK,
        "require(block.number <= type(uint40).max);\n        uint256 landed = block.number;",
        "test_shieldRecord_blockBound",
        "EvmError: Revert",
    ),
    _s(
        "the-relayer-as-the-payer",
        "bytes32 from = m == MetaTxLib.UA_POOL ? _ticketSubject() : MetaTxLib.pad(m);\n        "
        "ZetherLib.shield(ZetherTypes.UA.wrap(toUA), amount, _registry(), from);",
        "bytes32 from = m == MetaTxLib.UA_POOL ? _ticketSubject() : MetaTxLib.pad(m);\n        "
        "ZetherLib.shield(ZetherTypes.UA.wrap(toUA), amount, _registry(), MetaTxLib.pad(msg.sender));",
        "test_shieldRecord_signedByAnAddress",
        "the payer",
        SHIELD_LAYER,
    ),
    _s(
        "no-second-word",
        "        if (from == MetaTxLib.UA_POOL) r.payerUA = payer;\n",
        "",
        "test_shieldRecord_signedByADerivedUA",
        "the payer",
    ),
    _s(
        "the-amount-in-public-units",
        "| (amount << 160) |",
        "| ((amount * $().shieldScale) << 160) |",
        "test_shieldRecord_direct",
        "the amount in shielded units",
    ),
    _s(
        "the-seq-before-the-credit",
        "_shieldRecord(s.shieldRecords[ua][seq], payer, amount);",
        "_shieldRecord(s.shieldRecords[ua][seq - 1], payer, amount);",
        "test_shieldRecord_direct",
        "the payer",
    ),
    (
        "a-pool-payout-writes-one",
        [
            (
                SHIELD_LIB,
                "        s.creditRefs[ua][s.acct[ua].pendingSeq] = ref;",
                "        s.creditRefs[ua][s.acct[ua].pendingSeq] = ref;\n"
                "        if (s.entryRecords[ref].fromUA == 0) _shieldRecord(s.shieldRecords[ua][s.acct[ua].pendingSeq], ref, 1);",
            )
        ],
        forge("test/zether/pool/PoolRagequit.t.sol", "test_bothSources"),
        "no shield's record",
    ),
]
