# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The L0+L1 review fix round's mutants of cx V-12, cx V-13 and Fable R-5 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py
loads this directory)."""

from _common import LIG

JS = "clients/clientkeys/src/pqz-pool.js"
PY = "pqz-core/params/sets/gen_pool_hash.py"
RS = "pqz-core/pqzh/ligero/src/pool/hash.rs"
TJS = "cd clients/clientkeys && node --test test/pqz-pool.test.js"
TPY = "python3 -I pqz-core/params/sets/test_gen_pool_hash.py GenPoolHash.test_rows_cross_checked"

MUTANTS = [
    # cx V-12: the JS reader's permutation count not required
    (
        "rx-v12-js-permute-count",
        [(JS, "  if (kat.permute.length !== PERMUTE_ROWS)", "  if (false)")],
        TJS,
        "permute emptied",
    ),
    # cx V-12: the Python reader's permutation / compression counts not required
    (
        "rx-v12-py-counts",
        [(PY, '    if (len(kat["permute"]), len(kat["compress"])) != (PERMUTE_ROWS, COMPRESS_ROWS):', "    if False:")],
        TPY,
        "permute one row short",
    ),
    # cx V-13: the Rust emitter without the licence line (the committed outputs then differ from a fresh render)
    (
        "rx-v13-no-spdx",
        [
            (
                PY,
                '    o = ["// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0\\n"]\n'
                '    o.append("".join("//! " + line + "\\n" for line in hdr(name, variant, h).splitlines()))\n',
                '    o = ["".join("//! " + line + "\\n" for line in hdr(name, variant, h).splitlines())]\n',
            )
        ],
        "python3 -I pqz-core/params/sets/gen_pool_hash.py --check --set n2304-kmax4096",
        "differs",
    ),
    # Fable R-5: Tree::leaf's named bound dropped
    (
        "rx-r5-leaf-unnamed",
        [
            (
                RS,
                '        assert!(u64::from(idx) < self.next, "no leaf {idx}");\n        self.leaves',
                "        self.leaves",
            )
        ],
        LIG + " --test pool_hash leaf_past_the_end_named",
        "leaf_past_the_end_named",
    ),
]
