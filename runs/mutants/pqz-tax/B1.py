# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task B1: ops 16 and 17 in the Nethermind plugin. Run at the group's end, each through the plugin's test image."""

_NM = "pqz-core/nethermind"
_P = f"{_NM}/Nethermind.Pqz/PqzChainSpecEngineParameters.cs"


def nm(flt, corpus=False):
    """The plugin's tests matching `flt` (run-tests.sh: the docker SDK image), the corpus rebuilt first when asked."""
    pre = f"python3 -I {_NM}/corpus.py {_NM}/bin/corpus.jsonl > /dev/null && " if corpus else ""
    pool = f"PQZ_POOL_CORPUS=$PWD/{_NM}/bin/corpus-pool.jsonl"
    return f"{pre}PQZ_TEST_FILTER='{flt}' {pool} scripts/capped {_NM}/run-tests.sh"


TASKS["B1"] = [
    (
        "a-row-for-the-split-id",
        [
            (
                f"{_NM}/corpus.py",
                '        kind, e = ("split", "0") if r["split"] else ("honest", "1")\n',
                '        kind, e = ("honest", "1")\n',
            )
        ],
        nm("Name~Op16_rows", corpus=True),
        "Op16_rows",
    ),
    (
        "a-row-keyed-without-its-length",
        [(_P, "Key((byte)r.Op, (uint)r.StmtLen,", "Key((byte)r.Op, 0u,")],
        nm("Name~Gas_is_the_row"),
        "Gas_is_the_row",
    ),
    (
        "op-17-out-of-the-checked-table",
        [
            (
                _P,
                "HashSet<(int, string, int)> lib = library.Select(",
                "HashSet<(int, string, int)> lib = library.Where(r => r.Op != PqzSchedule.OpPoolNoteOutTax).Select(",
            )
        ],
        nm("Name~Pool_schedule_missing_an_op17_row_refused"),
        "Pool_schedule_missing_an_op17_row_refused",
    ),
]
