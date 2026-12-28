# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task A2 (PFS-0003, PFS-0004): the origin before the count byte of every PQZ blob a slot can name."""

CORE = f"{EVM}/src/pqz/PqzCore.sol"
QTAX = f"{EVM}/src/pqz/PqzTaxLib.sol"
PAYOUT = f"{EVM}/src/pqz/pool/PqzPoolWithdrawLib.sol"
OP1 = forge("test/pqz/PqzBlobOrigin.t.sol", "test_origin_op1")
RAGEQUIT = forge("test/pqz/pool/PqzPoolRagequit.t.sol", "test_hidden_creditsDepositor")
ORIGIN = "abi.encodePacked(o.from, o.sendCounter, ORIGIN_BALANCE)"
PACKED = "abi.encodePacked(t, o.from, o.sendCounter, ORIGIN_BALANCE, uint8(kv.length))"
TAIL = "abi.encodePacked(vs, nf.w0, nf.w1, PqzCore.ORIGIN_POOL, uint8(vs.length / 8))"

TASKS["A2"] = [
    (
        "the-counter-after",
        [(CORE, PACKED, PACKED.replace("sendCounter", "sendCounter + 1"))],
        OP1,
        "the counter before the payment",
    ),
    (
        "the-counter-after-in-the-fee-blob",
        [(CORE, ORIGIN, ORIGIN.replace("sendCounter", "sendCounter + 1"))],
        forge("test/as/confidential/PqzTax.t.sol", "test_everyForm_precompile"),
        "the counter before the payment",
    ),
    (
        "a-payout-as-from-a-balance",
        [(PAYOUT, TAIL, TAIL.replace("ORIGIN_POOL", "ORIGIN_BALANCE"))],
        RAGEQUIT,
        "the origin's kind",
    ),
    (
        "one-word-of-the-nullifier",
        [(PAYOUT, TAIL, TAIL.replace("nf.w1", "nf.w0"))],
        RAGEQUIT,
        "the nullifier's second word",
    ),
    (
        "the-origin-after-the-count",
        [
            (
                CORE,
                PACKED,
                "abi.encodePacked(t, uint8(kv.length), o.from, o.sendCounter, ORIGIN_BALANCE)",
            )
        ],
        OP1,
        "a known kind",
    ),
    (
        "a-version-in-a-plain-entry",
        [(CORE, "s.entryPtr[ref].blob = ptr;", "s.entryPtr[ref] = EntryPtr(ptr, 0, 0, 0, 1, false);")],
        OP1,
        "the entry's word is the pointer",
    ),
    (
        "none-in-the-fee-blob",
        [(QTAX, "o.vers[2], PqzCore._origin(o), uint8(1)", "o.vers[2], uint8(1)")],
        forge("test/as/confidential/PqzTax.t.sol", "test_everyForm_precompile"),
        "a known kind",
    ),
    (
        "rOf-with-the-old-tail",
        [(CORE, "        return len - _tailLen(n) - PqzCt.VP", "        return len - (33 + 8 * n) - PqzCt.VP")],
        OP1,
        "R does not move",
    ),
    (
        "every-leg-in-the-first-legs-version",
        [(CORE, "            _credit(o.rec[j], o.vers[j], ptr,", "            _credit(o.rec[j], o.vers[0], ptr,")],
        forge("test/pqz/PqzKeyVersionsToken.t.sol", "test_decoys_landOnCurrent"),
        "the leg in its own account's version",
    ),
]
