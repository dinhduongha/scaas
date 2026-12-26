# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""The pre-merge review of both routes (2026-12-24): one mutant for each check, record or event field no test read before it. A
library mutant rebuilds every token, so mutants that different tests kill share a build: a batch is killed only when the
tests that fail are exactly its mutants' own, one each."""

TVS = f"{EVM}/src/zether/ZetherTaxVerifier.sol"
TIP = f"{EVM}/src/zether/ZetherTaxInnerProduct.sol"
PVS = f"{EVM}/src/zether/pool/ZetherPoolTaxVerifier.sol"
BAL = f"{EVM}/src/zether/ZetherTaxLib.sol"
ROUTER = f"{EVM}/src/governance/GovernanceRouter.sol"


def balance(file, name):
    return f"test/zether/{file}.t.sol", name


def entry_(name):
    return "test/zether/pool/PoolWithdrawTax.t.sol", name


CANON = balance("ZetherTaxVerifier", "test_nonCanonicalScalarRejected_tax")
READ_BACK = entry_("test_deliveryAndLink_readBack_atTheLandingsEpoch")
ROUTER_FLOORS = "test/as/confidential/PqzTaxConfig.t.sol", "test_router_fixedFloors_relayed"

# (name, the edit, its test)
SINGLE = [
    ("sigma-response-above-r", [(TVS, "            if (x.z[i] >= x.r) return false;\n", "")], CANON),
    ("range-scalar-above-r", [(TIP, "            if (b.sc[i] >= b.r) return (false, st);\n", "")], CANON),
    (
        "pool-response-above-r",
        [(PVS, "            if (x.z[i] >= x.r) return false;\n", "")],
        ("test/zether/pool/ZetherPoolTaxMsm.t.sol", "test_nonCanonicalResponseRejected"),
    ),
    (
        "pool-taxFloor-not-compared",
        [(LIB, "p.taxFloor != w.taxFloor || ", "")],
        entry_("test_termsMismatch_refused"),
    ),
    ("pool-minAmt-not-compared", [(LIB, "|| p.minAmt != minAmt", "")], entry_("test_termsMismatch_refused")),
    (
        "pool-feeRateLo-not-compared",
        [(LIB, "p.feeRateLo != feeRateLo || ", "")],
        entry_("test_feeFloorMismatch_refused"),
    ),
    (
        "pool-tax-envelope-checked-for-the-payee",
        [(LIB, "_envelope(c, 1, ZetherTypes.UA.wrap(p.taxAccount)", "_envelope(c, 1, ZetherTypes.UA.wrap(p.payee)")],
        entry_("test_envelopes_refused"),
    ),
    (
        "pool-named-asp-root-not-checked",
        [(LIB, ": !ZetherPoolLib._inWindow(l.aspRoots, l.aspSeq, aspRoot)", ": false")],
        entry_("test_namedAsp_unpostedRoot_refused"),
    ),
    (
        "pool-delivery-not-checked",
        [(LIB, "        ZetherPoolLib._checkDelivery(delivery, creator);\n", "")],
        entry_("test_dear_spendRules"),
    ),
    ("pool-credit-epoch-0", [(LIB, "SSTORE2.write(r), ZetherLib.$().auditorEpoch", "SSTORE2.write(r), 0")], READ_BACK),
    ("pool-link-epoch-0", [(LIB, "link.cCp)), z.auditorEpoch", "link.cCp)), 0")], READ_BACK),
    ("pool-link-loses-dA", [(LIB, "abi.encode(link.cA, link.dA, ", "abi.encode(link.cA, link.cA, ")], READ_BACK),
    ("pool-delivery-of-leaf-0", [(LIB, "_storeDelivery(changeIndex, ", "_storeDelivery(0, ")], READ_BACK),
    (
        "pool-event-without-relayer-and-fee",
        [(LIB, "p.feePayee, p.relayer, p.fee, changeIndex", "p.feePayee, 0, 0, changeIndex")],
        entry_("test_events_noAmount"),
    ),
    (
        "balance-auditor-epoch-not-recorded",
        [(BAL, "        ZetherLib._auditorEntry(s, entryRef, abi.encode(t.net.cAud), auditorUA, auditorCheck);\n", "")],
        balance("ZetherTaxEffects", "test_auditorKey_ofTheLandingsEpoch"),
    ),
    (
        "balance-event-counter-0",
        [(BAL, "            pp.sendCounter,\n            t.payId,", "            0,\n            t.payId,")],
        balance("ZetherTaxEffects", "test_events_noAmount"),
    ),
    (
        "balance-sender-not-registered",
        [(BAL, "        ZetherLib._requireRegistered(c, from);\n", "")],
        balance("ZetherTax", "test_unregisteredParty_refused"),
    ),
    (
        "router-class-floor-0",
        [(ROUTER, "rateMaxPpm, capped, floor, chainUid)", "rateMaxPpm, capped, uint64(0), chainUid)")],
        ROUTER_FLOORS,
    ),
    (
        "router-fee-floor-0",
        [(ROUTER, "abi.encode(feeRatePpm, feeFloor, chainUid)", "abi.encode(feeRatePpm, uint64(0), chainUid)")],
        ROUTER_FLOORS,
    ),
]


def batch(rows):
    """One forge run of the rows' tests; its last line says whether the tests that failed are exactly these, each in its file.
    stderr passes through: the guard reads there when `capped` holds its slot."""
    files, names = sorted({t[0] for _, _, t in rows}), sorted({t[1] for _, _, t in rows})
    run = forge("{" + ",".join(files) + "}" if len(files) > 1 else files[0], "(" + "|".join(names) + ")")
    want = " ".join(sorted(f"{file}:{name}" for _, _, (file, name) in rows))
    red = """awk '/^Encountered/ {split($NF, f, ":")} f[1] && match($0, /test_[A-Za-z0-9_]*\\(/) """
    red += """{print f[1] ":" substr($0, RSTART, RLENGTH - 1)}' "$o" | LC_ALL=C sort -u | paste -sd ' '"""
    return (
        f'o=$(mktemp); ({run}) >"$o"; rc=$?; cat "$o"; red=$({red}); rm -f "$o"; echo "red: $red"; '
        f'[ "$red" = "{want}" ] && echo "exactly the {len(rows)} named tests red"; exit $rc'
    )


# the k-th mutant of a test goes to batch k
_batches = []
for _row in SINGLE:
    for _b in _batches:
        if all(_row[2] != r[2] for r in _b):
            _b.append(_row)
            break
    else:
        _batches.append([_row])
TASKS["MR"] = [
    (
        " + ".join(n for n, _, _ in b),
        [e for _, es, _ in b for e in es],
        batch(b),
        f"exactly the {len(b)} named tests red",
    )
    for b in _batches
]
