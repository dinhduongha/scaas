# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The shards of CI's contract-evm: which test directories each cell runs, and the check that together they are the suite.
  python3 -I script/ci_shards.py --self-test
  python3 -I script/ci_shards.py cells             check, then `contract_evm_cells=<json>`, the job's matrix (one cell per set
                                                   and shard; ci.yml's job `changes` writes it to its outputs)
  python3 -I script/ci_shards.py ran <shard> <log> every test file of the shard has a "Ran N tests for" line in forge's log
The check: every test file under test/ is matched by exactly one shard, and every pattern matches one. A new directory
is in no shard until it is written into SHARDS, and CI is red until then. A pattern is a forge --match-path glob: `*`
crosses `/` there as in fnmatch. forge 1.9.0 compiles src, test's helpers and the matched *.t.sol only (get_sources_to_compile),
so a shard also narrows the compile. Weights: suite seconds of runs 50940366398 and 51222561893."""

import fnmatch
import json
import pathlib
import re
import sys

EVM = pathlib.Path(__file__).resolve().parent.parent
SETS = EVM.parent.parent / "pqz-core" / "params" / "sets"


def dirs(names):
    return [f"test/{d}/*" for d in names.split()]


SHARDS = {
    "ua": dirs("ua"),
    "pqz": dirs("pqz pqzh"),
    "zether": dirs("zether pqvault pqchat gas gas8037"),
    # test/[A-Z]*: the files of test/ itself (a directory's name starts in lower case)
    "core": ["test/[A-Z]*"]
    + dirs(
        "account as common confidential factory fork governance hedera liquidity merge metatx p6f research v2 wallet wrap"
    ),
    # compares with the pre-split releases, built at the committed set: that set only (at another set: at-set.sh's `modules`)
    "modules": dirs("modules"),
}
DEFAULT_SET_ONLY = {"modules"}
TEST_FN = re.compile(r"^\s*function (test|invariant|statefulFuzz|table)\w*\s*\(", re.M)


def test_files(root=EVM):
    """Every *.t.sol under test/, and any other .sol there that declares a test function."""
    out = []
    for p in sorted((root / "test").rglob("*.sol")):
        if p.name.endswith(".t.sol") or TEST_FN.search(p.read_text(encoding="utf-8")):
            out.append(p.relative_to(root).as_posix())
    return out


def match(path, globs):
    return any(fnmatch.fnmatchcase(path, g) for g in globs)


def problems(files, shards):
    bad = []
    for f in files:
        on = [s for s, globs in shards.items() if match(f, globs)]
        if len(on) != 1:
            bad.append(f"{f}: in {'no shard' if not on else 'shards ' + ', '.join(on)}")
    for s, globs in shards.items():
        bad += [f"shard {s}: {g} matches no test file" for g in globs if not any(match(f, [g]) for f in files)]
    return bad


def cells(sets, committed):
    assert committed in sets, (committed, sets)
    return [
        {"set": s, "shard": name, "paths": globs[0] if len(globs) == 1 else "{" + ",".join(globs) + "}"}
        for s in sets
        for name, globs in SHARDS.items()
        if s == committed or name not in DEFAULT_SET_ONLY
    ]


def not_ran(shard, files, log):
    """The shard's test files with no suite in forge's log. A *Handler.t.sol is an invariant's handler: it holds no test."""
    ran = set(re.findall(r"Ran \d+ tests? for (test/[^:\s]+):", log))
    want = [f for f in files if f.endswith(".t.sol") and not f.endswith("Handler.t.sol") and match(f, SHARDS[shard])]
    return [f for f in want if f not in ran]


def self_test():
    ok = {"a": ["test/a/*"], "b": ["test/b/*", "test/[A-Z]*"]}
    files = ["test/Root.t.sol", "test/a/A.t.sol", "test/a/sub/B.t.sol", "test/b/C.t.sol"]
    assert problems(files, ok) == []
    assert problems([*files, "test/new/D.t.sol"], ok) == ["test/new/D.t.sol: in no shard"]
    assert problems([*files, "test/lower.t.sol"], ok) == ["test/lower.t.sol: in no shard"]
    two = {**ok, "c": ["test/a/sub/*"]}
    assert problems(files, two) == ["test/a/sub/B.t.sol: in shards a, c"]
    assert problems(files, {**ok, "c": ["test/gone/*"]}) == ["shard c: test/gone/* matches no test file"]
    # the real tree: whole; a shard or one of its directories left out is named
    real = test_files()
    assert problems(real, SHARDS) == [], problems(real, SHARDS)
    for s, globs in SHARDS.items():
        for g in globs:
            assert problems(real, {**SHARDS, s: [x for x in globs if x != g]}), (s, g)
    got = cells(["s1", "s2"], "s2")
    assert [c["set"] for c in got if c["shard"] == "modules"] == ["s2"]
    assert len(got) == 2 * len(SHARDS) - 1 and len({(c["set"], c["shard"]) for c in got}) == len(got)
    log = "Ran 1 test for test/ua/A.t.sol:AT\nRan 12 tests for test/ua/x/B.t.sol:BT\n"
    fs = ["test/ua/A.t.sol", "test/ua/x/B.t.sol", "test/ua/CHandler.t.sol", "test/v2/D.t.sol"]
    assert not_ran("ua", fs, log) == []
    assert not_ran("ua", [*fs, "test/ua/E.t.sol"], log) == ["test/ua/E.t.sol"]
    print("ci_shards.py self-test: ok")


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    files = test_files()
    if argv == ["cells"]:
        bad = problems(files, SHARDS)
        if bad:
            sys.exit("ci_shards.py: write each into one shard of SHARDS\n" + "\n".join(bad))
        committed = re.search(r'constant NAME = "(.*)";', (EVM / "src/pqz/PqzSet.sol").read_text(encoding="utf-8"))[1]
        sets = sorted(d.name for d in SETS.glob("n*-kmax*") if d.is_dir())
        print("contract_evm_cells=" + json.dumps(cells(sets, committed), separators=(",", ":")))
    elif len(argv) == 3 and argv[0] == "ran" and argv[1] in SHARDS:
        bad = not_ran(argv[1], files, pathlib.Path(argv[2]).read_text(encoding="utf-8", errors="replace"))
        if bad:
            sys.exit(f"ci_shards.py: shard {argv[1]}: no suite ran for\n" + "\n".join(bad))
        print(f"ci_shards.py: every test file of shard {argv[1]} ran")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
