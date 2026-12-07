# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Controls of retired_ids_check.py (core-l0 PQP-0001): a retired id planted in a tracked file is found as hex (either
case) and as raw bytes, an allow-listed path is not, an untracked file is not, a live id is not; the tree itself passes.

    python3 -I scripts/test_retired_ids_check.py
"""

import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import retired_ids_check as r  # noqa: E402


def git(d, *a):
    subprocess.run(["git", "-C", d, *a], check=True, capture_output=True)


def main():
    ids = r.retired()
    lab, h = next((k, v) for k, v in ids.items() if k.endswith("/v6"))
    live = bytes.fromhex("9c2af7b3" + "00" * 28)  # not an id of the table
    with tempfile.TemporaryDirectory() as d:
        git(d, "init", "-q")
        files = {
            "a/copy.json": b'{"stmt": "0x' + h.hex().upper().encode() + b'"}',
            "b/input.bin": b"\x07" + h + b"\x00",
            "pqz-core/stmt/src/sets.rs": h.hex().encode(),  # allow-listed
            "c/runs/2026-01-01.txt": h.hex().encode(),  # allow-listed (run record)
            "runs/2026-01-01-gate-summary.txt": h.hex().encode(),  # allow-listed (a root-level run record, cx F-9)
            "e/runsx/fixture.bin": h,  # not a run record: found
            "d/live.bin": live,
        }
        for f, b in files.items():
            os.makedirs(os.path.join(d, os.path.dirname(f)), exist_ok=True)
            open(os.path.join(d, f), "wb").write(b)
        git(d, "add", "--", *files)
        open(os.path.join(d, "untracked.bin"), "wb").write(h)
        got = sorted(r.scan(d, ids))
        assert got == [("a/copy.json", lab, "hex"), ("b/input.bin", lab, "raw"), ("e/runsx/fixture.bin", lab, "raw")], (
            got
        )
        # one allow-list row removed: its file is found (the list is what keeps it quiet)
        less = [x for x in r.ALLOW if x[0] != "pqz-core/stmt/src/sets.rs"]
        assert ("pqz-core/stmt/src/sets.rs", lab, "hex") in r.scan(d, ids, less)
    assert r.main([]) == 0, "the tree holds a retired id outside the allow-list"
    print("test_retired_ids_check: ok")


if __name__ == "__main__":
    main()
