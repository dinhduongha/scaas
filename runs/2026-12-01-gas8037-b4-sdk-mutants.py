# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""gas-8037 T4 (ARCH-POS-33, B-4, owner 2026-11-30): the SDK's margin on the regular part only. Each mutant breaks one part
of `op/gas.rs` `with_calldata`, killed by the SDK's op tests through scripts/capped (runs/mutants_lib.py on
scripts/mutant_guard.py: baseline first, every file restored byte for byte, a target differing from HEAD refused):
python3 runs/2026-12-01-gas8037-b4-sdk-mutants.py check | run [name ...]
RETIRED (owner 2026-12-01, ARCH-POS-33): B-4 is reverted, the margin covers both parts again; its targets are gone, so
this runner refuses to run. Kept with its record (the .txt beside it, 3 / 3 killed at 9d695b023)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

G = "clients/scaas-sdk/src/op/gas.rs"
CMD = "cd clients/scaas-sdk && CAPPED_MEM=3G ../../scripts/capped cargo test --locked --features pqchat-records --lib -- op::"
LINE = "    let gas = regular.saturating_add(g.saturating_sub(r));\n"
MUTANTS = [
    ("the margin on the whole again", [(G, LINE, "    let gas = total(g);\n")], CMD, "quoted_regular_bound"),
    ("the state part dropped", [(G, LINE, "    let gas = regular;\n")], CMD, "quoted_regular_bound"),
    (
        "the state part with the margin",
        [(G, LINE, "    let gas = regular.saturating_add(with_margin(g.saturating_sub(r)));\n")],
        CMD,
        "quoted_regular_bound",
    ),
]

if __name__ == "__main__":
    sys.exit("retired: B-4 reverted (owner 2026-12-01)")
    main("b4-sdk", MUTANTS, prefix="2026-12-01-gas8037")
