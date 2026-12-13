# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 30, the owner's noisy-pass rule (2026-12-13, corrected the same day) over the two n2304 rows whose figure
exceeds its ceiling (op 9 0217a990 648, 7825-margin 11,720,288; op 10 0217a990 55992, floor-bound 11,301,372). Every
other row keeps the max over its passes as recorded. Stdlib only; python3 -I.

    2026-12-13-t30-noisy.py              print the report (with --write: and write 2026-12-13-t30-noisy.json)
    2026-12-13-t30-noisy.py --check      recompute and compare with 2026-12-13-t30-noisy.json: exit 1 on any difference
    2026-12-13-t30-noisy.py --self-test  the rule on fixed passes, and a wrong recorded figure failing the check

The rule, per row: a pass is noisy when its p99 (t_row) > 1.12 x the median p99 of that row over all its passes; at
least two clean passes, else the row is measured again (no figure); the figure = the max gas over the clean passes.
The noisy passes stay in the record. The old figure is the run record's (§4): the max gas over passes 1 and 2. Passes:
1, 2 (calib-l1final-n2304-kmax4096-pass<N>-ops89101112131415.txt) and the l1p95 --pool-rows passes from 3 on, less
DISCARDED (owner 2026-12-13: op 10's passes 5 and 6, the host not quiet) and every pass whose output carries a
"# DISCARDED:" line (2026-12-13-t30-step.sh: a capped slot held at the pass end); they stay in the record and the report.
Each pass's p50 is printed and recorded as information only (owner 2026-12-13: no p50-based flag or discard)."""

import glob
import json
import os
import re
import statistics
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "2026-12-13-t30-noisy.json")
DAY = "2026-12-13"
NOISY = 1.12


def num(s):
    return float(s.split()[0].replace(",", ""))


def table(text, first):
    """the rows of the markdown table whose header starts with `first`, as dicts by column name"""
    lines = text.splitlines()
    for i, l in enumerate(lines):
        if l.startswith(first):
            head = [c.strip() for c in l.strip().strip("|").split("|")]
            out = []
            for r in lines[i + 2 :]:
                if not r.startswith("|"):
                    break
                out.append(dict(zip(head, (c.strip() for c in r.strip().strip("|").split("|")))))
            return out
    return []


def pass_of(f):
    return int(re.search(r"-pass(\d+)-", os.path.basename(f)).group(1))


ROWS = {"op 9 0217a990 648": ("7825-margin", 11_720_288), "op 10 0217a990 55992": ("floor-bound", 11_301_372)}
SET = "n2304-kmax4096"
DISCARDED = {
    ("op 10 0217a990 55992", 5): "owner 2026-12-13: host not quiet",
    ("op 10 0217a990 55992", 6): "owner 2026-12-13: host not quiet",
}


def gather(here=HERE, discarded=DISCARDED):
    """{row name: [(pass, p99, gas)]} less the discarded passes, and {row name: {pass: p50}} over every pass"""
    rows, p50 = {}, {}
    files = sorted(glob.glob(os.path.join(here, f"{DAY}-calib-l1final-{SET}-pass[12]-ops89101112131415.txt")))
    files += sorted(
        f for f in glob.glob(os.path.join(here, f"{DAY}-calib-l1p95-{SET}-pass*-ops*.txt")) if pass_of(f) > 0
    )
    for f in files:
        text = open(f).read()
        mark = re.search(r"^# DISCARDED: (.*)$", text, re.M)
        for r in table(text, "| op | id | stmtLen | valid inputs | valid n | p50"):
            k = f"op {r['op']} {r['id']} {r['stmtLen']}"
            if k in ROWS:
                p50.setdefault(k, {})[pass_of(f)] = num(r["p50 valid ms"])
                if mark:
                    discarded.setdefault((k, pass_of(f)), mark.group(1))  # the default DISCARDED: compute reports it
                if (k, pass_of(f)) not in discarded:
                    rows.setdefault(k, []).append((pass_of(f), num(r["t_row ms"]), int(num(r["gas"]))))
    return rows, p50


def rule(passes):
    """(figure or None, noisy pass ids, median p99)"""
    med = statistics.median(p99 for _, p99, _ in passes)
    noisy = [p for p, p99, _ in passes if p99 > NOISY * med]
    clean = [g for p, _, g in passes if p not in noisy]
    return (max(clean) if len(clean) >= 2 else None), noisy, med


def compute(rows, p50=None):
    out = {}
    for k, ps in sorted(rows.items()):
        fig, noisy, med = rule(ps)
        old = max(g for p, _, g in ps if p in (1, 2))
        out[k] = {
            "passes": {str(p): [p99, g] for p, p99, g in sorted(ps)},
            "medianP99": med,
            "noisy": noisy,
            "old": old,
            "figure": fig,
        }
        if p50 is not None:
            out[k]["discarded"] = {str(p): why for (r, p), why in sorted(DISCARDED.items()) if r == k}
            out[k]["p50"] = {str(p): v for p, v in sorted(p50[k].items())}
    return out


def self_test():
    fig, noisy, _ = rule([(1, 10.0, 3_000), (2, 10.5, 3_100), (3, 13.0, 3_900)])
    assert (fig, noisy) == (3_100, [3]), (fig, noisy)  # median 10.5: 13.0 > 11.76 is noisy, 10.5 is not
    assert rule([(1, 10.0, 3_000), (2, 11.2, 3_400)])[0] == 3_400  # 11.2 <= 1.12 x 10.6: both clean
    assert rule([(1, 10.0, 3_000), (2, 13.0, 3_900)])[0] is None  # 13.0 > 1.12 x 11.5: one clean pass, measure again
    rows = {"x": [(1, 10.0, 3_000), (2, 10.5, 3_100), (3, 13.0, 3_900)]}
    good = compute(rows)
    assert check(good, rows) == []
    bad = json.loads(json.dumps(good))
    bad["x"]["figure"] = 3_900  # the max over every pass, the noisy one included: a wrong figure
    assert check(bad, rows) == ["x"], "a wrong recorded figure must fail"
    import tempfile

    with tempfile.TemporaryDirectory() as d:  # a pass marked "# DISCARDED:" by step.sh is left out of the rule
        head = "| op | id | stmtLen | valid inputs | valid n | p50 valid ms | t_row ms | gas |\n|---|---|---|---|---|---|---|---|\n"
        for n, tail in ((3, ""), (4, "\n# DISCARDED: capped slot held at the pass end: heavy.2\n")):
            with open(os.path.join(d, f"{DAY}-calib-l1p95-{SET}-pass{n}-ops1.txt"), "w") as f:
                f.write(head + "| 9 | 0217a990 | 648 | x | 1000 | 20.0 | 25.0 | 10,000,000 |\n" + tail)
        disc = {}
        rows, _ = gather(d, disc)
        assert rows == {"op 9 0217a990 648": [(3, 25.0, 10_000_000)]}, rows
        assert disc == {("op 9 0217a990 648", 4): "capped slot held at the pass end: heavy.2"}, disc
    print(
        "self-test: ok (the rule on fixed passes; a wrong recorded figure fails the check; a marked pass is discarded)"
    )


def check(recorded, rows, p50=None):
    now = compute(rows, p50)
    return [k for k in sorted(set(now) | set(recorded)) if now.get(k) != recorded.get(k)]


def report(res):
    for k, v in res.items():
        kind, ceil = ROWS[k]
        print(f"{k} ({kind} {ceil:,}): median p99 {v['medianP99']:.3f} ms")
        print("| pass | p99 ms | / median | gas | noisy |\n|---|---|---|---|---|")
        for p, (p99, g) in v["passes"].items():
            print(
                f"| {p} | {p99:.3f} | {p99 / v['medianP99']:.3f} | {g:,} | {'yes' if int(p) in v['noisy'] else '-'} |"
            )
        new = (
            "measure again (fewer than two clean passes)"
            if v["figure"] is None
            else f"{v['figure']:,} ({v['figure'] - ceil:+,} against the figure)"
        )
        print(
            f"dropped: {', '.join(map(str, v['noisy'])) or 'none'}; old {v['old']:,} ({v['old'] - ceil:+,}) -> new {new}"
        )
        print(f"discarded: {v['discarded'] or 'none'}; p50 ms by pass (information) {v['p50']}\n")


def main(argv):
    if argv[1:] == ["--self-test"]:
        self_test()
        return 0
    rows, p50 = gather()
    res = compute(rows, p50)
    if argv[1:] == ["--check"]:
        bad = check(json.load(open(OUT)), rows, p50)
        print(
            "noisy figures: " + ("match the record" if not bad else f"DIFFER on {len(bad)} rows: {', '.join(bad[:5])}")
        )
        return 1 if bad else 0
    report(res)
    if argv[1:] == ["--write"]:
        with open(OUT, "w") as f:
            json.dump(res, f, indent=1)
            f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
