# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task A1 (PFS-0001, PFS-0002): the credit index and the origin of every Zether transfer."""

ZLIB = f"{EVM}/src/zether/ZetherLib.sol"
ZTAX = f"{EVM}/src/zether/ZetherTaxLib.sol"
TAX_LEGS = forge("test/zether/ZetherTaxEffects.t.sol", "test_creditIndex_eachLeg")
EVERY = forge("test/zether/ZetherCreditIndex.t.sol", "test_creditIndex_everyEntry")
WORD = "the credit's payment"


def _z(name, old, new, expect, test=EVERY):
    return (name, [(ZLIB, old, new)], test, expect)


TASKS["A1"] = [
    _z(
        "no-word-single",
        "_creditRef(s, to, abi.encode(t.cOut), dOut, entryRef);",
        "_credit(s, to, abi.encode(t.cOut), dOut);",
        WORD,
    ),
    _z(
        "no-word-legs",
        "_creditRef(s, to[j], abi.encode(legs[j].cOut), dOut, entryRef);",
        "_credit(s, to[j], abi.encode(legs[j].cOut), dOut);",
        WORD,
    ),
    _z(
        "the-seq-before-the-credit",
        "s.creditRefs[ua][s.acct[ua].pendingSeq] = ref;",
        "s.creditRefs[ua][s.acct[ua].pendingSeq - 1] = ref;",
        WORD,
    ),
    _z(
        "a-shield-writes-a-word",
        '_credit(s, ua, _ver().g1MulBase(amount), "");',
        '_creditRef(s, ua, _ver().g1MulBase(amount), "", bytes32(uint256(1)));',
        "0: a shield's, or no credit",
    ),
    _z(
        "no-origin-single",
        "        _origin(s, entryRef, pp);\n        _creditRef(s, to, ",
        "        _creditRef(s, to, ",
        "the sender",
    ),
    _z(
        "the-counter-after",
        "(ZetherTypes.UA.unwrap(pp.from), pp.sendCounter);",
        "(ZetherTypes.UA.unwrap(pp.from), pp.sendCounter + 1);",
        "the counter before the payment",
    ),
    _z(
        "another-reference",
        "EntryRecord storage o = s.entryRecords[entryRef];",
        "EntryRecord storage o = s.entryRecords[bytes32(uint256(entryRef) ^ 1)];",
        "the sender",
    ),
    _z(
        "an-origin-of-a-hidden-deposit",
        "        if (!leg.on) {\n            _origin(s, entryRef, pp);\n",
        "        _origin(s, entryRef, pp);\n        if (!leg.on) {\n",
        "no origin",
        forge("test/zether/pool/PoolDepositHidden.t.sol", "test_sinkNeverCredited"),
    ),
    _z(
        "every-leg-at-the-first-legs-seq",
        "_creditRef(s, to[j], abi.encode(legs[j].cOut), dOut, entryRef);",
        (
            "_credit(s, to[j], abi.encode(legs[j].cOut), dOut);\n"
            "            s.creditRefs[to[j]][s.acct[to[0]].pendingSeq] = entryRef;"
        ),
        WORD,
    ),
    (
        "the-tax-leg-at-the-payees-seq",
        [
            (
                ZTAX,
                "_creditLeg(s, pp.to[1], t.tax, dOut, entryRef)\n        );",
                (
                    "_creditLeg(s, pp.to[1], t.tax, dOut, 0)\n        );\n"
                    "        s.creditRefs[pp.to[1]][s.acct[pp.to[0]].pendingSeq] = entryRef;"
                ),
            )
        ],
        TAX_LEGS,
        WORD,
    ),
    (
        "the-fee-leg-at-the-tax-accounts-seq",
        [
            (
                ZTAX,
                "if (pp.to.length == 3) r = bytes.concat(r, _creditLeg(s, pp.to[2], t.relayFee, dOut, entryRef));",
                (
                    "if (pp.to.length == 3) {\n"
                    "            r = bytes.concat(r, _creditLeg(s, pp.to[2], t.relayFee, dOut, 0));\n"
                    "            s.creditRefs[pp.to[2]][s.acct[pp.to[1]].pendingSeq] = entryRef;\n"
                    "        }"
                ),
            )
        ],
        TAX_LEGS,
        WORD,
    ),
]
