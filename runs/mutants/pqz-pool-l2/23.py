# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 23's mutants (PQP-0009's accounting paragraph): the pool's ledger, killed by the invariants of
test/pqz/pool/invariant/PqzPoolLedger.t.sol. Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope.
UNAUDITED tooling.

`ledger-stepB-moves-totalShielded-by-w` takes step B's `w` (the record's `wMemo`, the handler's `W`) off `totalShielded`
beside `feeB`; `ledger-ragequit-hidden-moves-total` takes the deposit's denomination off `totalShielded` on payout 2 (the
hidden credit stays shielded); `ledger-public-deposit-unscaled` moves `denomination` public units into `SHIELD_POOL`, not
`denomination · shieldScale`; `ledger-link-omits-fee` leaves the withdraw's `fee` in `totalShielded` at the link;
`ledger-step2-keeps-reserve` keeps step 1's reservation after its step 2."""

POOL = "smartcontracts/evm/src/pqz/pool/"
T = "test/pqz/pool/invariant/PqzPoolLedger.t.sol"
P2 = "            (s.outBlob, s.auditorEpoch) = (c.entryPtr[ref], c.entryAuditorMeta[ref].epoch);\n"


def m(name, edits, test):
    """A forge mutant: its edits, the one invariant that kills it, in the pool directory's compile set."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(T, test, "pqz/pool"), test)


MUTANTS = [
    m(
        "ledger-stepB-moves-totalShielded-by-w",
        (
            POOL + "PqzPoolWithdrawLib.sol",
            "        c.totalShielded -= r.feeB;\n",
            "        c.totalShielded -= r.feeB + uint64(r.wMemo);\n",
        ),
        "invariant_shieldPoolBalance",
    ),
    m(
        "ledger-ragequit-hidden-moves-total",
        (
            POOL + "PqzPoolExitLib.sol",
            P2,
            P2 + "            c.totalShielded -= l.deposits[r.depositNo].denomination;\n",
        ),
        "invariant_shieldPoolBalance",
    ),
    m(
        "ledger-public-deposit-unscaled",
        (POOL + "PqzPoolLayer.sol", "d.denomination * s.shieldScale)", "d.denomination)"),
        "invariant_shieldPoolBalance",
    ),
    m(
        "ledger-link-omits-fee",
        (
            POOL + "PqzPoolWithdrawLib.sol",
            "PqzCore.$().totalShielded -= uint256(s.w) + s.fee + r.feeL;",
            "PqzCore.$().totalShielded -= uint256(s.w) + r.feeL;",
        ),
        "invariant_ledgerPartition",
    ),
    m(
        "ledger-step2-keeps-reserve",
        (POOL + "PqzPoolTree.sol", "        t.reservedLeaves -= 1;\n", ""),
        "invariant_reserved",
    ),
]
