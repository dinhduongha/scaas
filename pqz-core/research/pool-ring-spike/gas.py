# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The entry gas of a pool row at a measured verify time [estimate]: the row's calldata and execution from
pqz-core/nethermind/pool-ceilings.json (PQP-53's figures), the precompile priced at `ms` x 0.373 M gas (the calibration's
price per ms) under B (no build per call):
    regular = 15,000 + 16 calldata + execution + price;  floor = 15,000 + 64 calldata;  entry = max(regular, floor)
against 2^24 = 16,777,216 (EIP-7825) and 2^24 - 1,000,000 (the 7825 margin). Research, UNAUDITED. Stdlib only.
    python3 -I gas.py <set> <relation> <flags> <matrix> <ms> [<ms> ...]"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CEIL = os.path.join(HERE, "../../nethermind/pool-ceilings.json")
CAP, MARGIN, PER_MS = 1 << 24, 1_000_000, 373_000


def row(s, rel, flags, matrix):
    with open(CEIL) as fh:
        rows = json.load(fh)["sets"][s]["rows"]
    (r,) = [r for r in rows if (r["relation"], r["flags"], r["matrix"]) == (rel, flags, matrix)]
    return r


def entry(r, ms):
    regular = 15_000 + 16 * r["calldata"] + r["execution"] + round(ms * PER_MS)
    floor = 15_000 + 64 * r["calldata"]
    return max(regular, floor), regular, floor


def main(a):
    r = row(*a[:4])
    for ms in map(float, a[4:]):
        e, reg, fl = entry(r, ms)
        fits = "fits with margin" if e <= CAP - MARGIN else "fits" if e <= CAP else "OVER"
        print(f"{' '.join(a[:4])} {ms:.2f} ms: entry {e:,} (regular {reg:,}, floor {fl:,}); 2^24 {e - CAP:+,}: {fits}")


if __name__ == "__main__":
    assert row("n2304-kmax4096", "NOTE-IN", "A0C1L0U0", "p2")["calldata"] == 211985
    # the diagnosis' op 8 base: 7,495,228 + price
    assert entry(row("n2304-kmax4096", "NOTE-IN", "A0C1L0U0", "p2"), 0)[1] == 7_495_228
    main(sys.argv[1:])
