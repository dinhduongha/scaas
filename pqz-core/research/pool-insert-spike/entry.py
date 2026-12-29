# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Ops 9 and 10 at n2304-kmax4096 with the tree insert as one batched precompile op [estimate]: gas.py's formula and
pool-ceilings.json's calldata and execution (../pool-ring-spike/gas.py), the verify p99 of spike C (RESULTS.md section 6,
"verify, C + Csr + options"), the insert part replaced:
    execution' = execution - today's insert + the op path's insert + the op's price
today's insert and the op path's insert are this spike's forge figures (regular gas of the whole isolated insert
transaction, as the ceilings' own figure); the op's price = 1000 ceil(373 p99_ms) + 3 ceil(input / 32) (the PQZ
precompile's rule, 0.373 M per ms). Research, UNAUDITED. Stdlib only.
    python3 -I entry.py"""

import importlib.util
import math
import os

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("gas", os.path.join(HERE, "../pool-ring-spike/gas.py"))
gas = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gas)

SET = "n2304-kmax4096"
# spike C's verify p99, ms (RESULTS.md section 6)
VERIFY = {(9, "mds"): 21.6, (9, "p2"): 25.3, (10, "mds"): 24.6, (10, "p2"): 28.1}
ROWS = {9: ("WITHDRAW-COMMIT", "A1C1L1U0"), 10: ("WITHDRAW-HIDDEN", "A0C1L0U1")}
# forge (sol/InsertSpike.t.sol, target/logs/forge-n2304.log): today's insert 1 (its largest), regular
TODAY = {"mds": 5_545_534, "p2": 3_988_498}
# the op path (lazy writes), the largest regular over the run: index 2^32 - 3 (30 set bits: 60 cold SLOADs), the mock
# precompile cold; a precompile the node keeps warm costs 3,124 less (test_callCost: 3,701 cold - 577 warm)
PRE_WORST, WARM = 247_148, 3_124
# the software path with lazy writes (insertLazy, no op: a chain without it, ARCH-POS-18), its largest regular
LAZY_WORST = {"mds": 4_893_409, "p2": 3_336_385}
MAX_INPUT = 32 + 64 + 64 * 31  # the largest op input with a frontier write (31 set bits); 32 set bits: 2,144 B
# native op p99, ms: the largest batch p99 of the bench runs (RESULTS.md section 1)
P99 = {("ref", "mds"): 0.575, ("ref", "p2"): 0.718, ("opt", "mds"): 0.235, ("opt", "p2"): 0.346}


def price(ms, n=MAX_INPUT):
    return 1000 * math.ceil(373 * ms) + 3 * math.ceil(n / 32)


def main():
    cap, margin = gas.CAP, gas.CAP - gas.MARGIN
    print("op matrix impl call | execution -> execution' | regular | floor | entry | vs 2^24 | vs 2^24 - 1 M")
    for op, (rel, flags) in ROWS.items():
        for m in ("mds", "p2"):
            r = gas.row(SET, rel, flags, m)
            base, _, _ = gas.entry(r, VERIFY[(op, m)])
            print(f"{op} {m} today | {r['execution']:,} | entry {base:,} ({base - cap:+,})")
            ex = r["execution"] - TODAY[m] + LAZY_WORST[m]
            e, reg, fl = gas.entry({**r, "execution": ex}, VERIFY[(op, m)])
            print(
                f"{op} {m} software-lazy - | {r['execution']:,} -> {ex:,} | {reg:,} | {fl:,} | {e:,} | {e - cap:+,} | {e - margin:+,}"
            )
            for impl in ("ref", "opt"):
                for call, warm in (("cold", 0), ("warm", WARM)):
                    ex = r["execution"] - TODAY[m] + PRE_WORST - warm + price(P99[(impl, m)])
                    e, reg, fl = gas.entry({**r, "execution": ex}, VERIFY[(op, m)])
                    print(
                        f"{op} {m} {impl} {call} | {r['execution']:,} -> {ex:,} | {reg:,} | {fl:,} | {e:,} |"
                        f" {e - cap:+,} | {e - margin:+,}"
                    )


if __name__ == "__main__":
    assert price(1.0, 32) == 373_003
    main()
