# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task B6's chain mutant on the kind 5 release (plan 2026-12-04-public-wraps, B6 first item, run in B7), loaded by
runs/2026-12-04-public-wraps-mutants.py; local only (a fresh local Nethermind copy and the real provers:
scripts/e2e-public-wraps-pqz.sh, the pool schedule in force from block 0, test 13 skipped). PW-B6-1: the leg's `reserve`
not raised on wrap (`WrappedLib._pull`, linked by the kind 5 face as by kind 3's), killed by the stranger's `rescue(U)` on
the d = 2 public wrap moving value (script/pqz/public_wraps_e2e.py's `PW-B6-1` check). The command rebuilds the release
(out/pwb7) with the mutant first. Env: POOL_VECTORS and PQZ_PROVE as script/onchain/pqzpool.py. UNAUDITED tooling."""

WL = "smartcontracts/evm/src/metatx/WrappedLib.sol"
RAISE = "        L.reserve = reserve + received;\n"
BUILD = (
    'cd smartcontracts/evm && PATH="$HOME/.foundry/bin:$PATH" CAPPED_SLOT=2 "$CAPPED" env FOUNDRY_OUT=out/pwb7 '
    "FOUNDRY_CACHE_PATH=cache/pwb7 script/release.sh forge build src test/helpers/Mocks.sol && cd ../.."
)
RUN = 'PATH="$HOME/.foundry/bin:$PATH" PW_POOL_DELAY=0 PW_SKIP_TEST13=1 CAPPED_SLOT=2 "$CAPPED" scripts/e2e-public-wraps-pqz.sh'

MUTANTS = [
    (
        "PW-B6-1-kind5-reserve-not-raised-on-wrap",
        [(WL, RAISE, "        L.reserve = reserve;\n")],
        f"{BUILD} && {RUN}",
        "PW-B6-1: the stranger's rescue moved value",
    ),
]
