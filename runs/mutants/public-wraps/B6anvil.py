# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task B6's chain mutant (plan 2026-12-04-public-wraps, B6 first item, run in B7), loaded by
runs/2026-12-04-public-wraps-mutants.py; local only (a fresh anvil, the real provers: scripts/e2e-public-wraps.sh).
PW-B6-1: the leg's `reserve` not raised on wrap (`WrappedLib._pull`), killed by the stranger's `rescue(U)` on the d = 2
public wrap moving value (script/PublicWrapsE2E.s.sol's `PW-B6-1` check). The kind 5 form needs the local PQZ
Nethermind copy. UNAUDITED tooling."""

WL = "smartcontracts/evm/src/metatx/WrappedLib.sol"
RAISE = "        L.reserve = reserve + received;\n"

MUTANTS = [
    (
        "PW-B6-1-reserve-not-raised-on-wrap",
        [(WL, RAISE, "        L.reserve = reserve;\n")],
        'PATH="$HOME/.foundry/bin:$PATH" CAPPED_SLOT=1 "$CAPPED" scripts/e2e-public-wraps.sh',
        "PW-B6-1: the stranger's rescue moved value",
    ),
]
