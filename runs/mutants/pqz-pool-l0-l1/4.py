# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 4 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import GS, LINE, T4

MUTANTS = [
    (
        "gen-digest-skip-hash",
        [
            (
                GS,
                "    return hashlib.sha256(json.dumps(d, sort_keys=True).encode()).hexdigest()",
                '    return hashlib.sha256(json.dumps({k: v for k, v in d.items() if k != "hash"}, sort_keys=True).encode()).hexdigest()',
            )
        ],
        T4,
        "pool_digest_row_moves",
    ),
    (
        "gen-label-matrix",
        [
            (
                GS,
                "-n{p['n']}k{p['k']}t{p['t']}-{m}-keccak256-zk-proven/v1\"",
                "-n{p['n']}k{p['k']}t{p['t']}-mds-keccak256-zk-proven/v1\"",
            )
        ],
        T4,
        "pool_ids_are_labels_keccak",
    ),
    (
        "gen-digest-skip-layout",
        [(GS, LINE, '    return hashlib.sha256(json.dumps({k: v for k, v in d.items() if k != "layout"}, sort_keys=True).encode()).hexdigest()')],
        T4,
        "pool_digest_row_layout_swap",
    ),
    (
        "gen-digest-skip-iv",
        [(GS, LINE, '    return hashlib.sha256(json.dumps(d | {"hash": {k: v for k, v in d["hash"].items() if k != "IV"}}, sort_keys=True).encode()).hexdigest()')],
        T4,
        "pool_digest_row_iv_word",
    ),
    (
        "gen-digest-skip-limits",
        [(GS, LINE, '    return hashlib.sha256(json.dumps({k: v for k, v in d.items() if k not in ("max_input", "max_proof")}, sort_keys=True).encode()).hexdigest()')],
        T4,
        "pool_digest_row_limits",
    ),
]
