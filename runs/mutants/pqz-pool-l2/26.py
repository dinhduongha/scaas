# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 26's mutants (the pool's gas pins and rows): a pin read for its own variant (an `A1` row pointed at the `A0`
one), a row's regular and state gas apart in the generated table (a row's state folded into its regular), the SDK table's relayed exclusion from the real token (never the router-and-stub floor), the stand-in's
op 13 one price per (mode, matrix) with no length term, and §10.1's step 2 of an excluded record with no `PATH` call.
Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling.

`gas-exclude-row-keeps-stub` edits the SDK table outside smartcontracts/, so the list runs serially (the lane synced
from the mutated work tree; script/pqz/lanes.sh copies the table's GovernanceRouter.json)."""

G = "smartcontracts/evm/test/pqz/pool/PqzPoolGas.t.sol"
PINS = "smartcontracts/evm/test/pqz/pool/PqzPoolPins.sol"
PRE = "smartcontracts/evm/test/pqz/pool/PqzPoolPrecompile.sol"
EXIT = "smartcontracts/evm/src/pqz/pool/PqzPoolExitLib.sol"
PIN = "smartcontracts/evm/test/vectors/pqz-pool-gas/n2304-kmax4096.json"
REF = "clients/scaas-sdk/gas/reference/GovernanceRouter.json"
T = "test/pqz/pool/PqzPoolGas.t.sol"


def m(name, edits, test):
    """A forge mutant: its edits, the one test that kills it."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(T, test, "pqz/pool"), test)


MUTANTS = [
    m(
        "gas-pin-reads-other-variant",
        (
            PINS,
            '        uint256 want = vm.parseJsonUint(vm.readFile(f), string.concat(".", k));',
            '        uint256 want = vm.parseJsonUint(vm.readFile(f), string.concat(".", vm.replace(k, "_named_A1", "_all_A0")));',
        ),
        "test_gas_withdraw_A1",
    ),
    m(
        "gas-row-state-folded-into-regular",
        (
            PIN,
            '"pqz_pool_mtxPoolDepositHidden_k4_precompile_mds_all_A0C0L0U0_regular": 4660136',
            '"pqz_pool_mtxPoolDepositHidden_k4_precompile_mds_all_A0C0L0U0_regular": 26903276',
        ),
        "test_rows_regularAndStateApart",
    ),
    m(
        "gas-exclude-row-keeps-stub",
        (REF, '"measured": 1474881,', '"measured": 274992,'),
        "test_gas_mtxPqzPoolExclude_realToken",
    ),
    m(
        "standin-op13-length-term",
        (
            PRE,
            "            return merkleGas[2 * uint8(input[2]) + uint8(input[1])];",
            "            return merkleGas[2 * uint8(input[2]) + uint8(input[1])] + 3 * ((input.length + 31) / 32);",
        ),
        "test_standIn_op13_fixedPrice",
    ),
    m(
        "step2-assoc-path-called-when-excluded",
        (
            EXIT,
            "        if (l.deposits[n].excluded) return;\n        PqzPoolDigest memory leaf = assocLeaf(l, n, hash);",
            "        PqzPoolDigest memory leaf = assocLeaf(l, n, hash);",
        ),
        "test_treeWrites_callsPerEntry",
    ),
]
