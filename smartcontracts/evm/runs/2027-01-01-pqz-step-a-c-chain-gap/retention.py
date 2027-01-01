# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""One row of run.sh from gap.py's log: the largest verifier cost W that ran, the REST line 1 needs for it and the retention term,
which is that less forge's standard term of the same calldata (CTR-PQZ-0028's Change "verifier-rest-parts").
  retention.py <name> <gap.py's log> <the entry's env.json>    retention.py --self-test"""

import json
import re
import sys


def row(name, log, env):
    w = int(re.search(r"largest W that runs \(to the gas\) ([\d,]+)", log).group(1).replace(",", ""))
    runs = dict(re.findall(r"^  W (\d+) (True|False) ", log, re.MULTILINE))
    assert runs[str(w)] == "True" and runs[str(w + 1)] == "False", "the edge is not one: W runs, W + 1 does not"
    need = (1 << 24) - 5_000 - w - w // 63
    admitted = re.search(r"W admitted by line 1 ([\d,]+)", log).group(1)
    return (
        f"{name} | W admitted at REST {env['rest']:,}: {admitted} | largest W that runs {w:,} | REST it needs {need:,} | "
        f"forge standard {env['standard']:,} | retention {need - env['standard']:,}"
    )


def self_test():
    # the row of 2026-12-20 (step A of kind 12, 1,024 B): 326,686
    log = "n: W admitted by line 1 6,943,545, largest W that runs 1, gap 2\n  largest W that runs (to the gas) 6,629,582\n"
    log += "  W 6629582 True 1 \n  W 6629583 False 1 out of gas\n"
    r = row("n", log, {"rest": 9_699_000, "standard": 9_710_717})
    assert "REST it needs 10,037,403" in r and r.endswith("retention 326,686"), r
    try:
        row("n", log.replace("6629583 False", "6629583 True"), {"rest": 1, "standard": 1})
    except AssertionError:
        print("retention.py self-test: ok")
        return
    sys.exit("a W over the edge that ran passed")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    with open(sys.argv[2]) as lf, open(sys.argv[3]) as ef:
        print("[gap] " + row(sys.argv[1], lf.read(), json.load(ef)))
