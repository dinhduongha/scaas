# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The L0+L1 review fix round's mutants of cx C-3 and cx C-4 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this
directory)."""

from _common import LIG

JS = "clients/clientkeys/src/pqz-pool.js"
PY = "pqz-core/params/sets/gen_pool_hash.py"
RS = "pqz-core/pqzh/ligero/src/pool/hash.rs"
TJS = "cd clients/clientkeys && node --test test/pqz-pool.test.js"

MUTANTS = [
    (
        # cx C-3: map skips a hole again
        "rx-c3-map-skips-hole",
        [(JS, "    return Array.from(v, (x) => {", "    return v.map((x) => {")],
        TJS,
        "an array hole refused",
    ),
    (
        # cx C-4: the JS tag not checked
        "rx-c4-js-tag",
        [(JS, '    const [t] = words([tag], 1, "tag");', "    const t = BigInt(tag);")],
        TJS,
        "hash tag outside [0, q) refused",
    ),
    (
        # cx C-4: the Python tag not checked
        "rx-c4-py-tag",
        [(PY, '    (tag,) = words([tag], 1, h, "tag")\n', "")],
        "python3 -I pqz-core/params/sets/test_gen_pool_hash.py -k test_hash_inputs_refused",
        "test_hash_inputs_refused",
    ),
    (
        # cx C-4: the Rust tag not checked
        "rx-c4-rs-tag",
        [(RS, '    assert!(tag < crate::fq::Q, "pool hash: a tag outside [0, q)");\n', "")],
        LIG + " --test pool_hash capacity_tag_below_q",
        "capacity_tag_below_q",
    ),
]
