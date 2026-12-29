#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Review 3zh Fable F-9 (CI, plain text, no Docker): every row id of each chain/engine-pqz-provisional-<n>.json is one of
its set's compiled-in ids (Nethermind.Pqz/PqzSetIds.cs, written by gen_set.py), i.e. the node built for that set starts
on that schedule (PqzChainSpecEngineParameters.CheckIds at a fresh chain). fndsa-precompile FP-4: each file's optional
PQ keys (mldsa87Gas, fndsa512Gas, fndsa1024Gas), presence and value, equal those of the 0x0 schedule of
chain/engine-pqz.json (a key lost, added or changed fails, naming the key and the file). chain/engine-pqz.json (the
calibration's output, the default set's) is reported against the design set's ids and its pool ids (PoolIdMds, PoolIdP2;
the Merkle hash plan's Task 13: its pool schedule carries them): ok, or refused with the ids it carries. Exit 1 on any
provisional mismatch. check-provisional-ids.py --check runs the self-check over fixture files."""

import json, pathlib, re, sys, tempfile

OPTIONAL = ("mldsa87Gas", "fndsa512Gas", "fndsa1024Gas")


def set_ids(src):
    ids = {}
    for m in re.finditer(
        r'PQZ_SET_(N\d+)_KMAX\d+\s+public const string PqzlId = "([0-9a-f]{64})", PqzhId = "([0-9a-f]*)";\s+'
        r'public const string PqzlTaxId = "([0-9a-f]{64})";',
        src,
    ):
        # the taxed payment's op 16 under PQZL_TAX_ID (plan 2026-12-22-pqz-taxed-payment B1); the split id has no row
        ids[m.group(1).lower()] = {m.group(2), m.group(4)} | ({m.group(3)} if m.group(3) else set())
    if len(ids) != 4:
        sys.exit(f"PqzSetIds.cs: {len(ids)} sets parsed, expected 4")
    return ids


def pool_ids(src, n="n2304"):
    """The set's two pool ids and its two tax pool ids (op 17's; non-empty) from PqzSetIds.cs."""
    m = re.search(
        rf'PQZ_SET_{n.upper()}_KMAX\d+\s+public const string PqzlId = "[0-9a-f]*", PqzhId = "[0-9a-f]*";\s+'
        r'public const string PqzlTaxId = "[0-9a-f]*";\s+'
        r'public const string PoolIdMds = "([0-9a-f]{64})", PoolIdP2 = "([0-9a-f]{64})";\s+'
        r'public const string PoolTaxIdMds = "([0-9a-f]{64})", PoolTaxIdP2 = "([0-9a-f]{64})";',
        src,
    )
    if not m:
        sys.exit(f"PqzSetIds.cs: no pool ids of {n}")
    return set(m.groups())


def rows(path):
    return [r["id"].lower().removeprefix("0x") for s in json.loads(path.read_text())["schedules"] for r in s["pqz"]]


def genesis(path):
    """The 0x0 schedule of <path> (the reset's genesis schedule, whatever schedules follow it)."""
    return next(s for s in json.loads(path.read_text())["schedules"] if int(str(s["timestamp"]), 0) == 0)


def same(a, b, k):
    """Key <k> absent from both schedules, or the same positive JSON integer in both."""
    if k not in a or k not in b:
        return k not in a and k not in b
    return type(a[k]) is int and type(b[k]) is int and a[k] == b[k] > 0


def check_dir(here, ids):
    """The provisional files of <here> against <ids> and <here>/engine-pqz.json's 0x0 schedule: (failures, report lines)."""
    bad, lines = 0, []
    base = genesis(here / "engine-pqz.json")
    for n, want in sorted(ids.items()):
        f = here / f"engine-pqz-provisional-{n}.json"
        got = rows(f)
        other = sorted({i[:8] for i in got if i not in want})
        s0 = json.loads(f.read_text())["schedules"][0]
        # an absent key is not null, and a present price is a positive JSON integer (final L0 + L1 review D-5)
        keys = [f"{k} {s0.get(k, 'absent')} != {base.get(k, 'absent')}" for k in OPTIONAL if not same(s0, base, k)]
        fail = ([f"not the set ids {other}"] if other or not got else []) + [f"optional key {k}" for k in keys]
        lines.append(f"{f.name}: {len(got)} rows, {'ok' if not fail else 'FAIL: ' + '; '.join(fail)}")
        bad += bool(fail)
    return bad, lines


def check():
    """--check: fixture files, each optional key equal (passes), lost, added, changed, null and a float (each fails, naming the key and
    the file); a two-schedule engine-pqz.json whose later schedule differs in an optional key, the provisional file equal
    to 0x0 (passes)."""
    ids = {f"n{i}": {f"{i:064x}"} for i in (1, 2, 3, 4)}
    with tempfile.TemporaryDirectory() as d:
        here = pathlib.Path(d)
        sched = lambda ts, i, **k: {"timestamp": ts, "pqz": [{"op": 1, "id": f"0x{i:064x}"}]} | k
        write = lambda name, *s: (here / name).write_text(json.dumps({"schedules": list(s)}))
        base = {"mldsa87Gas": 14_000, "fndsa512Gas": 211}

        def run(prov_n1, engine=None):
            write("engine-pqz.json", *(engine or [sched("0x0", 0, **base)]))
            for i in (1, 2, 3, 4):
                write(f"engine-pqz-provisional-n{i}.json", sched("0x0", i, **base))
            write("engine-pqz-provisional-n1.json", sched("0x0", 1, **prov_n1))
            return check_dir(here, ids)

        assert run(base) == (0, [f"engine-pqz-provisional-n{i}.json: 1 rows, ok" for i in (1, 2, 3, 4)]), run(base)
        for name, keys, k in (
            ("lost", {"fndsa512Gas": 211}, "mldsa87Gas"),
            ("added", base | {"fndsa1024Gas": 223}, "fndsa1024Gas"),
            ("changed", base | {"fndsa512Gas": 210}, "fndsa512Gas"),
            ("null", base | {"fndsa1024Gas": None}, "fndsa1024Gas"),
            ("float", base | {"fndsa512Gas": 211.0}, "fndsa512Gas"),
        ):
            bad, lines = run(keys)
            assert bad == 1 and lines[0].startswith(
                "engine-pqz-provisional-n1.json: 1 rows, FAIL: optional key " + k
            ), (name, lines)
            print(f"  refused ({name}): {lines[0]}")
        null = base | {"fndsa512Gas": None}
        assert "FAIL: optional key fndsa512Gas" in run(null, [sched("0x0", 0, **null)])[1][0], "null in both"
        two = [sched("0x0", 0, **base), sched("0x10", 0, **(base | {"fndsa512Gas": 200, "fndsa1024Gas": 223}))]
        assert run(base, two)[0] == 0, "the 0x0 schedule, not the last"
        assert run(two[1] | {"timestamp": "0x0"}, two)[0] == 1, "control: the last schedule's keys fail"
    print("check-provisional-ids --check: ok")


def main():
    here = pathlib.Path(__file__).resolve().parent
    src = (here.parent / "Nethermind.Pqz" / "PqzSetIds.cs").read_text()
    ids = set_ids(src)
    bad, lines = check_dir(here, ids)
    print("\n".join(lines))
    got = rows(here / "engine-pqz.json")
    other = sorted({i[:8] for i in got if i not in ids["n2304"] | pool_ids(src)})
    print(
        f"engine-pqz.json (n2304-kmax4096): {'ok' if not other else 'refused at start-up, retired ids ' + str(other) + ' (the reset step or add-schedule.py renews it; a calibration pass never writes it)'}"
    )
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    check() if sys.argv[1:] == ["--check"] else main()
