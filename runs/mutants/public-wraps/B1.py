# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task B1's mutants (plan 2026-12-04-public-wraps: PWR-0001, PWR-0002, spec section 10 test 21), loaded by
runs/2026-12-04-public-wraps-mutants.py with its helpers in scope (`L`, `forge`, `FAC`, `LIB`). M15, M32, M33 and M44
applied to the pool sources the L2 plans built (PqzPoolInitLib, ZetherPoolLib, ZetherPoolVerifier), each killed by a row
of test 21 in test/pqz/pool/PublicWrapsTest21.t.sol or test/zether/pool/PublicWrapsTest21.t.sol (a kill by the L2 suites
does not count here). M32's set form runs at n2816-kmax65536, the one set where `HAS_POOL` is false (its own lane, the
mutated source copied there by at-set.sh). M44's PQZ pre-pool form (`CUSTOM` on a PQZ release that builds no pool) has no
target on these releases: Part S's record holds its kill (`cfg-custom-accepted-off-*`). M44's starved-`CUSTOM` form is the
same edit as M33-zether-starved-off and is not run twice. UNAUDITED tooling."""

PQ = "smartcontracts/evm/src/pqz/pool/PqzPoolInitLib.sol"
ZL = "smartcontracts/evm/src/zether/pool/ZetherPoolLib.sol"
ZV = "smartcontracts/evm/src/zether/pool/ZetherPoolVerifier.sol"
TP = "test/pqz/pool/PublicWrapsTest21.t.sol"
TZ = "test/zether/pool/PublicWrapsTest21.t.sol"

DEF = "            on = p.mode == DEFAULT && !regulated && !offchain && PqzSet.HAS_POOL && _probe();\n"
PROBE = "        if (!ok || n != 32) revert IOpenFactory.ProbeGasLow(gasleft());\n"
RET = "        return w == PqzSet.POOL_SELFTEST;\n"
ZDEF = "            if (z.mode == MODE_OFF || !plain || address(set) == address(0) || !_supported(set)) return;\n"
ZNOSET = "            if (address(set) == address(0)) revert IFactoryToken.ConfigFieldForOtherKind(4);\n"
ZNEED = "        if (gasleft() < need) revert IZetherPool.ProbeGasLow(gasleft());\n"
ZANS = "        if (!ok || r.length != 32) revert IZetherPool.ProbeGasLow(gasleft());\n"
ZCALL = "        (bool ok, bytes memory r) = address(set).staticcall(abi.encodeCall(set.isSupportedOnThisChain, ()));\n"
VMUST = "        if (!ok) revert IZetherPool.ProbeGasLow(gasleft());\n"
VFLOOR = "        if (gasleft() < _probeFloor()) revert IZetherPool.ProbeGasLow(gasleft());\n"


def at_n2816(path, test):
    """One forge test at n2816-kmax65536 in its own lane, the test's directory its compile set."""
    return (
        "env FOUNDRY_TEST=test/pqz FOUNDRY_SCRIPT=test/pqz FOUNDRY_OUT=out/t-pqz FOUNDRY_CACHE_PATH=cache/t-pqz "
        f"smartcontracts/evm/script/pqz/at-set.sh n2816-kmax65536 test --match-path {path} --match-test {test}"
    )


def m(name, edits, path, test, d):
    return (name, edits, forge(path, test, d), test)


MUTANTS = [
    # M15, first form: DEFAULT on the regulated kinds resolves on
    m(
        "M15-pqz-regulated-default-on",
        [(PQ, DEF, DEF.replace("!regulated && ", ""))],
        TP,
        "test21_default_regulated_off_noOp15Call",
        "pqz",
    ),
    m(
        "M15-zether-regulated-default-on",
        [(ZL, ZDEF, ZDEF.replace("!plain || ", ""))],
        TZ,
        "test21_default_offOnEveryIneligibleCase",
        "zether",
    ),
    # M15, second form: DEFAULT on an ineligible chain reverts
    m(
        "M15-pqz-ineligible-default-reverts",
        [(PQ, DEF, DEF + "            if (p.mode == DEFAULT && !on) revert IPqzPool.PoolUnsupportedOnThisChain();\n")],
        TP,
        "test21_default_offOnEveryIneligibleCase",
        "pqz",
    ),
    m(
        "M15-zether-ineligible-default-reverts",
        [
            (
                ZL,
                ZDEF,
                "            if (z.mode == MODE_OFF || !plain) return;\n"
                "            if (address(set) == address(0) || !_supported(set)) revert IFactoryToken.ConfigFieldForOtherKind(4);\n",
            )
        ],
        TZ,
        "test21_default_offOnEveryIneligibleCase",
        "zether",
    ),
    # M15, third form: OFF resolves on
    m(
        "M15-pqz-off-on",
        [(PQ, DEF, DEF.replace("p.mode == DEFAULT", "p.mode != CUSTOM"))],
        TP,
        "test21_off_resolvesOff_noOp15Call",
        "pqz",
    ),
    m(
        "M15-zether-off-on",
        [(ZL, ZDEF, ZDEF.replace("z.mode == MODE_OFF || ", ""))],
        TZ,
        "test21_off_resolvesOff",
        "zether",
    ),
    # M32: the set condition dropped (DEFAULT resolves on where HAS_POOL is false; at n2816-kmax65536)
    (
        "M32-pqz-set-condition-dropped",
        [(PQ, DEF, DEF.replace(" && PqzSet.HAS_POOL", ""))],
        at_n2816(TP, "test21_noOp15Call_noPoolSetOrOffchain"),
        "test21_noOp15Call_noPoolSetOrOffchain",
    ),
    # M32: the OFFCHAIN condition dropped
    m(
        "M32-pqz-offchain-dropped",
        [(PQ, DEF, DEF.replace("!offchain && ", ""))],
        TP,
        "test21_default_offOnEveryIneligibleCase",
        "pqz",
    ),
    # M32: op 15's answer not compared with POOL_SELFTEST
    m(
        "M32-pqz-answer-not-compared",
        [(PQ, RET, "        w;\n        return true;\n")],
        TP,
        "test21_default_offOnEveryIneligibleCase",
        "pqz",
    ),
    # M33: a failed op 15 call resolves to off (the sweep, its positive control: op 15 priced above 64 x the rest)
    m(
        "M33-pqz-failed-op15-off",
        [(PQ, PROBE, "        if (!ok || n != 32) return false;\n")],
        TP,
        "test21_gasSweep_default_direct",
        "pqz",
    ),
    # M33: a starved or failed isSupportedOnThisChain() resolves to off
    m(
        "M33-zether-starved-off",
        [(ZL, ZNEED, "        if (gasleft() < need) return false;\n")],
        TZ,
        "test21_starvedProbe_ProbeGasLow_bothModes",
        "zether",
    ),
    m(
        "M33-zether-failed-off",
        [(ZL, ZANS, "        if (!ok || r.length != 32) return false;\n")],
        TZ,
        "test21_starvedProbe_ProbeGasLow_bothModes",
        "zether",
    ),
    # M44: CUSTOM resolved to off, or accepted, on a release that does not build the kind's pool (the four-dependency env)
    m(
        "M44-zether-custom-without-pool-off",
        [(ZL, ZNOSET, "            if (address(set) == address(0)) return;\n")],
        TZ,
        "test21_ownOff_onReleaseWithoutPool_accepted_customRefused",
        "zether",
    ),
    m(
        "M44-zether-custom-without-pool-accepted",
        [(ZL, ZNOSET, "")],
        TZ,
        "test21_ownOff_onReleaseWithoutPool_accepted_customRefused",
        "zether",
    ),
    # M44: a must-succeed probe call that fails read as false (the twin, with its priced control in the same row)
    m(
        "M44-zether-must-succeed-false",
        [(ZV, VMUST, "        if (!ok) return out;\n")],
        TZ,
        "test21_twin_mustSucceedMsm_pricedAboveFloor_and_failing",
        "zether",
    ),
    # M44: the old low-gas `return false` restored (3 x the floor, as the old ZetherVerifier's 3 x PROBE_GAS)
    m(
        "M44-zether-lowgas-false-restored",
        [(ZV, VFLOOR, VFLOOR + "        if (gasleft() < 3 * _probeFloor()) return false;\n")],
        TZ,
        "test21_gasSweep_highFloorTwin_neverCreatesOff",
        "zether",
    ),
    # M44: probeGas() forwarded as a stipend
    m(
        "M44-zether-floor-as-stipend",
        [(ZL, ZCALL, ZCALL.replace("address(set).staticcall(", "address(set).staticcall{gas: need}("))],
        TZ,
        "test21_twin_mustSucceedMsm_pricedAboveFloor_and_failing",
        "zether",
    ),
]
