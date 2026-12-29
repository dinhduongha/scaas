# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The relocation pass before Task 26's mutants (owner 2026-12-16, controller calls T26r-1..4): module O's views forwarded
by `PqzPoolLayer._lib` / `_libRaw` into `PqzPoolViewLib` / `PqzPoolStmtLib`, the `OFFCHAIN` verdict check in
`PqzPoolStmtLib.requireVerdict`, the pool signature check in `PqzPoolExitLib.poolAuth`, and step 1's signed twin in Q
(kinds 5, 12, 13) / P (kind 4). Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling.

`twin-stub-routed-to-o` sends kind 4's twin forwarder to O again (the twin's routing); `view-selector-swapped` forwards
`poolDeposits` under `poolDeposit`'s library entry; `libraw-revert-as-return` returns a library's revert data as an answer;
`statement-view-ungated` drops `PoolDisabled` before a forwarded statement view; `verdict-psid-dropped` passes no
`poolPsid` to the moved verdict check; `poolauth-holder-unchecked` drops the moved signature check's holder rule."""

LAYER = "smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol"
EXIT = "smartcontracts/evm/src/pqz/pool/PqzPoolExitLib.sol"
FACE4 = "smartcontracts/evm/src/pqz/NormalPqzToken.sol"
POOL = "pqz/pool"
TWIN4 = (
    "        IUARegistry.UASig calldata,\n"
    "        IPqzToken.PqzSignedVerdict calldata\n"
    "    ) external returns (bytes32 _p0) {\n"
    "        _forward(_MP);\n"
)


def m(name, edits, path, test, d=POOL):
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(path, test, d), test)


MUTANTS = [
    m(
        "twin-stub-routed-to-o",
        (FACE4, TWIN4, TWIN4.replace("_forward(_MP)", "_forward(_MO)")),
        "test/modules/Groups.t.sol",
        "test_g_everyStubForwardsToItsModule",
        "modules",
    ),
    m(
        "view-selector-swapped",
        (
            LAYER,
            "        _view(PqzPoolViewLib.poolDeposits.selector);\n",
            "        _view(PqzPoolViewLib.poolDeposit.selector);\n",
        ),
        "test/pqz/pool/PqzPoolViews.t.sol",
        "test_view_poolDeposits",
    ),
    m(
        "libraw-revert-as-return",
        (
            LAYER,
            "            if ok { return(0, returndatasize()) }\n            revert(0, returndatasize())\n",
            "            return(0, returndatasize())\n",
        ),
        "test/pqz/pool/PqzPoolViews.t.sol",
        "test_pages_countAbove100_refused",
    ),
    m(
        "statement-view-ungated",
        (
            LAYER,
            "        _poolOn();\n        _lib(address(PqzPoolStmtLib), PqzPoolStmtLib.stepA.selector);\n",
            "        _lib(address(PqzPoolStmtLib), PqzPoolStmtLib.stepA.selector);\n",
        ),
        "test/pqz/pool/PqzPoolViews.t.sol",
        "test_statementViewsOnPoolOffToken_refused",
    ),
    m(
        "verdict-psid-dropped",
        (LAYER, "                PqzPoolStore.layout().psid,\n", "                bytes32(0),\n"),
        "test/pqz/pool/PqzPoolOffchain.t.sol",
        "test_mtxPoolWithdraw_verdictBound",
    ),
    m(
        "poolauth-holder-unchecked",
        (EXIT, "        if (!PqzCore._usable(proven, ptr)) revert IUARegistry.UAPqzHolder(ua);\n", ""),
        "test/pqz/pool/PqzPoolDepositPublic.t.sol",
        "test_signerNotPqzHolder",
    ),
]
