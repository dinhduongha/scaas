#!/usr/bin/env python3
"""CTR-TOK-0024 size gate over `forge build src --sizes --json`.

Limits: token implementations (TOKENS) 20,480 B, every other contract 24,576 B (EIP-170), init code 49,152 B
(EIP-3860). A contract named in the baseline may exceed its limit but never its recorded size (a ratchet: it can only
shrink); `<name>.init` does the same for the init code. A baseline entry that now fits is reported, so it gets removed.
forge's report leaves out a library with no view function in its ABI, so every library of `src/` is measured from its
artifact (`out/` next to the baseline), known by solc's call protection at the head of its runtime. A library named in the
baseline keeps that entry as a ratchet even when it fits; the "remove it" note is for the contracts over their limit.

CTR-GOV-0019: above every limit and every baseline row sits the ceiling of the SCaaS testnet, `maxCodeSize` 0x20000 with
EIP-7954 left out: runtime 131,072 B, init code 262,144 B (2 x maxCodeSize, measured without EIP-7954,
`pqz-core/nethermind/runs/2026-11-03-code-size-probe.txt`).
T66b (spec 2026-11-09-t66b-library-organisation.md §2): the size window is closed (no contract above 65,536 B; the
`_above64KiB` pin is gone). Every contract has a form, `release` (a token kind's face, the DEX), `module` (a body module,
script/KindModules.sol's list and the DEX's D), `library` or `plain`, and the form's T-1 line (the 60 M deploy line in runtime
bytes) is an error above it, its T-2 line (57 M) a notice: release 35,386 / 33,594, module 35,570 / 33,780, library 35,694 /
33,903, plain 35,286 / 33,516 (the registry's fit). Every baseline row names its form in `_forms` (a pin: a row whose form
differs from the computed one, or has none, is an error), and a row with a form stays a ratchet even when it fits.

ARCH-POS-0041 (owner 2026-12-06): the baseline is a directory, `size-baseline/<dir>.json` per source directory of `src/`
(`<dir>` the directory a row's contract is declared in, its artifact's file there); each file holds its rows and their
`_forms`, `_comment.json` the history. A row in another directory's file, or in two files, is an error.

Controller call 21 (owner ruling 2026-12-13): the gate runs on the release build (script/release.sh, FOUNDRY_OUT
out/release: the faces of kinds 5, 11, 12 and 13 on via-IR); the via-IR job's `<name>.via-ir` twins are dropped (`profile_dupes`).

usage: [FOUNDRY_OUT=out/release] size_gate.py <sizes.json> <size-baseline/>       exit 1 on a violation
       size_gate.py --union <old size-baseline.json> <size-baseline/>   the files' union equals the old file
"""

import glob
import json
import os
import sys

TOKENS = {"NormalToken", "WrappedToken", "NormalZetherToken", "WrappedZetherToken", "NormalPqzToken", "WrappedPqzToken"}
TOKEN_LIMIT, EIP170, EIP3860 = 20_480, 24_576, 49_152
EIP7954 = 65_536
CEILING, INIT_CEILING = EIP7954, 2 * EIP7954  # CTR-GOV-0019 Change 2026-12-21: EIP-7954 runtime and init limits
LIBRARY_HEAD = "0x73" + "00" * 20 + "3014"  # PUSH20 <self, filled in at deployment> ADDRESS EQ
LINES = {
    "release": (35_386, 33_594),
    "module": (35_570, 33_780),
    "library": (35_694, 33_903),
    "plain": (35_286, 33_516),
}


def check(sizes, baseline, libraries=(), forms=None):
    """`forms` (name -> form): the T-1 / T-2 lines of each contract's form, and a formed row kept as a ratchet."""
    errs, notes = [], []
    forms = forms or {}
    for name, s in sorted(sizes.items()):
        rt, init = s["runtime_size"], s["init_size"]
        limit = TOKEN_LIMIT if name in TOKENS else EIP170
        allowed = baseline.get(name)
        allowed_init = baseline.get(f"{name}.init")
        if rt > CEILING:
            errs.append(f"{name}: runtime {rt} > {CEILING} (the ceiling, CTR-GOV-19)")
        if name in forms:
            t1, t2 = LINES[forms[name]]
            if rt > t1:
                errs.append(f"{name}: runtime {rt} > {t1} (the {forms[name]} T-1 line, 60 M)")
            elif rt > t2:
                notes.append(f"{name}: runtime {rt} > {t2} (the {forms[name]} T-2 line, 57 M; at most {t1})")
        if init > INIT_CEILING:
            errs.append(f"{name}: init {init} > {INIT_CEILING} (the init ceiling, CTR-GOV-19)")
        if init > EIP3860 and allowed_init is None:
            errs.append(f"{name}: init {init} > {EIP3860} (EIP-3860)")
        elif allowed_init is not None and init > allowed_init:
            errs.append(f"{name}: init {init} > baseline {allowed_init} (it may only shrink)")
        elif allowed_init is not None and init <= EIP3860:
            notes.append(f"{name}: init fits ({init} <= {EIP3860}); remove {name}.init from the baseline")
        if rt > limit and allowed is None:
            errs.append(f"{name}: runtime {rt} > {limit}")
        elif allowed is not None and rt > allowed:
            errs.append(f"{name}: runtime {rt} > baseline {allowed} (it may only shrink)")
        elif allowed is not None and rt <= limit and name not in libraries and name not in forms:
            notes.append(f"{name}: fits ({rt} <= {limit}); remove it from the baseline")
    return errs, notes


def forms_of(root, sizes, libraries):
    """Each contract's form: a library by its head, a module by script/KindModules.sol's list (and the DEX's D), a release
    by its kind's modules file (`<Kind>Modules.sol` -> `<Kind>`) or the DEX, else plain."""
    import re

    src = open(os.path.join(root, "script", "KindModules.sol")).read()
    mods = set(re.findall(r'"\w+\.sol:(\w+)"', src))
    rel = {f.removesuffix("Modules") for f in re.findall(r'"(\w+)\.sol:\w+"', src) if f.endswith("Modules")} | {
        "SCaaSDex"
    }
    return {
        n: "library" if n in libraries else "module" if n in mods else "release" if n in rel else "plain" for n in sizes
    }


def forms_errors(rows, pinned, computed):
    """`_forms` names every row's form, the computed one."""
    if pinned is None:
        return ["_forms: missing from the baseline"]
    errs = [f"{n}: a baseline row without a form in _forms" for n in sorted(rows) if n not in pinned]
    errs += [
        f"{n}: _forms says {f}, the contract is a {computed.get(n)}"
        for n, f in sorted(pinned.items())
        if computed.get(n) != f
    ]
    return errs


def out_dir(root):
    """The build's artefacts: `<root>/$FOUNDRY_OUT` when set (script/release.sh builds into `out/release`), else
    `<root>/out`, as test/v2/LinkClosure.t.sol reads them."""
    return os.path.join(root, os.environ.get("FOUNDRY_OUT") or "out")


def profile_dupes(sizes):
    """Controller call 21 (owner 2026-12-13): the release profile compiles the faces of kinds 5, 11, 12 and 13 with via-IR
    (foundry's compilation_restrictions), and that job writes `<name>.via-ir` twins of the legacy contracts it compiles
    beside them, never deployed (the faces link nothing). A twin is dropped when its legacy row is there; one without it
    is an error. A contract both jobs compile outside `src/` (OpenZeppelin's) is reported as `<name>.default` for its
    legacy build: kept under its plain name."""
    kept = {n.removesuffix(".default"): v for n, v in sizes.items() if not n.endswith(".via-ir")}
    twinless = [n for n in sorted(sizes) if n.endswith(".via-ir") and n.removesuffix(".via-ir") not in kept]
    return kept, [f"{n}: a profile build with no legacy twin" for n in twinless]


def library_sizes(root):
    """Sizes of every library of `<root>/src` from `<out>/<file>.sol/<name>.json` (`out_dir`), as forge's report gives them
    (a link placeholder counts as its 20 bytes)."""
    length = lambda o: (len(o["object"]) - 2) // 2  # noqa: E731
    sizes = {}
    for sol in glob.glob(os.path.join(root, "src", "**", "*.sol"), recursive=True):
        rel = os.path.relpath(sol, root)
        # forge moves a file whose name another source shares to out/<its directory>/<file>/: the artifact counts
        # only when its compilation target is this source (a test/ file of the same name is not it)
        for art in glob.glob(os.path.join(out_dir(root), "**", os.path.basename(sol), "*.json"), recursive=True):
            j = json.load(open(art))
            target = j.get("metadata", {}).get("settings", {}).get("compilationTarget", {rel: None})
            if rel in target and j["deployedBytecode"]["object"].startswith(LIBRARY_HEAD):
                name = os.path.basename(art)[: -len(".json")]
                sizes[name] = {"runtime_size": length(j["deployedBytecode"]), "init_size": length(j["bytecode"])}
    return sizes


def src_dirs(root):
    """Each contract's source directory under `<root>/src` (`.` for src itself) as its baseline file's stem, from its
    artifact's file name: a nested directory with `/` -> `-` (`src/ua/verifiers` -> `ua-verifiers`), the flat naming
    the gate checks rows against (review X-2)."""
    out = {}
    for sol in glob.glob(os.path.join(root, "src", "**", "*.sol"), recursive=True):
        d = os.path.relpath(os.path.dirname(sol), os.path.join(root, "src")).replace(os.sep, "-")
        for art in glob.glob(os.path.join(out_dir(root), os.path.basename(sol), "*.json")):
            out.setdefault(os.path.basename(art)[: -len(".json")], set()).add(d)
    return out


def load_baseline(path):
    """The baseline's files merged, `{"_forms": {...}, row: size, ...}`, and each key's file stem: the one checked
    loader (`e2e.py` reads through it). A key in two files is an error (returned), and so is a directory or an entry
    that is not `*.json` in it: the files are flat (follow-up FC-1)."""
    raw, where, errs = {"_forms": {}}, {}, []
    for d in sorted(os.listdir(path)):
        if os.path.isdir(os.path.join(path, d)):
            errs.append(f"{d}/: a directory in the baseline; its files are flat")
        elif not d.endswith(".json"):
            errs.append(f"{d}: not a .json file in the baseline")
    for f in sorted(glob.glob(os.path.join(path, "*.json"))):
        stem = os.path.basename(f)[: -len(".json")]
        with open(f) as fh:
            part = json.load(fh)
        for k, v in part.items():
            items = v.items() if k == "_forms" else [(k, v)]
            for kk, vv in items:
                tgt = raw["_forms"] if k == "_forms" else raw
                tag = f"_forms.{kk}" if k == "_forms" else kk
                if tag in where:
                    errs.append(f"{tag}: in {where[tag]}.json and {stem}.json")
                where[tag] = stem
                tgt[kk] = vv
    return raw, where, errs


def placement_errors(where, dirs):
    """Every row (and its `_forms` entry) in its contract's source directory's file."""
    errs = []
    for tag, stem in sorted(where.items()):
        name = tag.removeprefix("_forms.").removesuffix(".init")
        if tag.startswith("_") and not tag.startswith("_forms."):
            continue
        d = dirs.get(name)
        if d is not None and {stem} != d:
            errs.append(f"{tag}: in {stem}.json, its contract's source directory is {'/'.join(sorted(d))}")
    return errs


def main(argv):
    sizes = json.load(open(argv[1]))
    raw, where, errs0 = load_baseline(argv[2])
    baseline = {k: v for k, v in raw.items() if not k.startswith("_")}
    root = os.path.dirname(os.path.abspath(argv[2].rstrip("/")))
    errs0 += placement_errors(where, src_dirs(root))
    libraries = library_sizes(root)
    sizes.update(libraries)
    sizes, dupe_errs = profile_dupes(sizes)
    libraries = {n: v for n, v in libraries.items() if n in sizes}
    errs0 += dupe_errs
    forms = forms_of(root, sizes, libraries) if os.path.exists(os.path.join(root, "script", "KindModules.sol")) else {}
    missing = {k.removesuffix(".init") for k in baseline} - set(sizes)
    errs, notes = check(sizes, baseline, libraries, forms)
    errs = errs0 + errs
    errs += [f"{name}: in the baseline, no such contract" for name in sorted(missing)]
    if forms:
        errs += forms_errors({k for k in baseline if not k.endswith(".init")}, raw.get("_forms"), forms)
    big = [n for n in sizes if sizes[n]["runtime_size"] > EIP7954]
    errs += [
        f"{n}: runtime {sizes[n]['runtime_size']} > {EIP7954} (the size window is closed, T66b)" for n in sorted(big)
    ]
    print(
        "largest per form: "
        + ", ".join(
            f"{f} " + max(((sizes[n]["runtime_size"], n) for n in sizes if forms.get(n) == f), default=(0, "-"))[1]
            for f in LINES
        )
    )
    for n in notes:
        print("note:", n)
    for e in errs:
        print("error:", e)
    print(f"size gate: {len(errs)} error(s), {len(sizes)} contracts")
    return 1 if errs else 0


def union(old, path):
    """The baseline files' union against the one file it was split from: every key, every value, `_forms` too."""
    with open(old) as fh:
        o = json.load(fh)
    u, _, errs = load_baseline(path)
    o.setdefault("_forms", {})
    for k in sorted(set(o) | set(u)):
        if k == "_forms":
            continue
        if o.get(k) != u.get(k):
            errs.append(f"{k}: {o.get(k)!r:.60} -> {u.get(k)!r:.60}")
    errs += [
        f"_forms.{k}: {o['_forms'].get(k)} -> {u['_forms'].get(k)}"
        for k in sorted(set(o["_forms"]) | set(u["_forms"]))
        if o["_forms"].get(k) != u["_forms"].get(k)
    ]
    return errs, len(o), len(u)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--union"] and len(sys.argv) == 4:
        bad, n, m = union(sys.argv[2], sys.argv[3])
        for b in bad:
            print("error:", b)
        print(f"size baseline union: {len(bad)} difference(s), {m} keys in the files, {n} in {sys.argv[2]}")
        sys.exit(1 if bad else 0)
    if sys.argv[1:] == ["--self-test"]:
        import tempfile

        os.environ.pop("FOUNDRY_OUT", None)  # the self-test's builds are under `<root>/out`
        s = lambda rt, init=0: {"runtime_size": rt, "init_size": init}
        assert check({"A": s(24_576)}, {}) == ([], [])
        assert check({"A": s(24_577)}, {})[0]
        assert check({"NormalToken": s(20_481)}, {})[0]
        assert check({"WrappedZetherToken": s(20_481)}, {})[0]
        assert check({"X": s(26_000)}, {"X": 26_000}) == ([], [])
        assert check({"X": s(26_001)}, {"X": 26_000})[0]
        assert check({"X": s(20_000)}, {"X": 26_000})[1]
        assert check({"A": s(1, 49_153)}, {})[0]
        assert check({"A": s(1, 50_000)}, {"A.init": 50_000}) == ([], [])
        assert check({"A": s(1, 50_001)}, {"A.init": 50_000})[0]
        assert check({"A": s(1, 40_000)}, {"A.init": 50_000})[1]
        assert check({"L": s(9_000)}, {"L": 9_000}, {"L"}) == ([], [])
        assert check({"L": s(9_001)}, {"L": 9_000}, {"L"})[0]
        assert check({"L": s(9_000)}, {"L": 9_000})[1]
        # CTR-GOV-0019 (Change 2026-12-21): the ceiling is EIP-7954's, 65,536 B runtime and 131,072 B init,
        # and binds with a baseline row too
        assert check({"X": s(65_536)}, {"X": 65_536}) == ([], [])
        assert check({"X": s(65_537)}, {"X": 65_537})[0]
        assert check({"A": s(1, 131_072)}, {"A.init": 131_072}) == ([], [])
        assert check({"A": s(1, 131_073)}, {"A.init": 131_073})[0]
        # T66b: the form's T-1 line is an error, its T-2 line a notice; a formed row stays a ratchet when it fits
        assert check({"M": s(35_570)}, {"M": 35_570}, (), {"M": "module"})[0] == []
        assert check({"M": s(35_571)}, {"M": 35_571}, (), {"M": "module"})[0]
        assert check({"M": s(33_781)}, {"M": 33_781}, (), {"M": "module"})[1]
        assert check({"R": s(20_000)}, {"R": 20_000}, (), {"R": "release"}) == ([], [])
        assert check({"R": s(35_387)}, {"R": 35_387}, (), {"R": "release"})[0]
        assert check({"P": s(35_287)}, {"P": 35_287}, (), {"P": "plain"})[0]
        assert check({"L": s(35_695)}, {"L": 35_695}, {"L"}, {"L": "library"})[0]
        # controller call 21 (owner 2026-12-13): the release profile's per-file via-IR job writes `<name>.via-ir`
        # twins of the legacy contracts it compiles beside the faces (never deployed): dropped when the legacy twin is
        # there, an error when it is not (a via-IR build the gate cannot place)
        assert profile_dupes({"L": s(20_000), "L.via-ir": s(26_666)}) == ({"L": s(20_000)}, [])
        assert profile_dupes({"L.via-ir": s(1)})[1] == ["L.via-ir: a profile build with no legacy twin"]
        assert profile_dupes({"F": s(24_869)}) == ({"F": s(24_869)}, [])
        assert profile_dupes({"P.default": s(10), "P.via-ir": s(11)}) == ({"P": s(10)}, [])
        assert forms_errors({"A"}, {"A": "module"}, {"A": "module"}) == []
        assert forms_errors({"A"}, {}, {"A": "module"})
        assert forms_errors({"A"}, {"A": "plain"}, {"A": "module"})
        assert forms_errors({"A"}, None, {})
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "src", "a"))
            open(os.path.join(root, "src", "a", "L.sol"), "w").close()
            os.makedirs(os.path.join(root, "out", "L.sol"))
            for name, head in (("L", LIBRARY_HEAD), ("C", "0x6080")):
                json.dump(
                    {"bytecode": {"object": "0x" + "00" * 40}, "deployedBytecode": {"object": head + "00" * 2}},
                    open(os.path.join(root, "out", "L.sol", f"{name}.json"), "w"),
                )
            assert library_sizes(root) == {"L": s(25, 40)}
            # a library of the same file name under test/, moved by forge: only src/'s counts
            os.makedirs(os.path.join(root, "out", "a", "L.sol"))
            os.rename(os.path.join(root, "out", "L.sol", "L.json"), os.path.join(root, "out", "a", "L.sol", "L.json"))
            meta = lambda t: {"settings": {"compilationTarget": {t: "L"}}}  # noqa: E731
            for d, t, n in (("a", "src/a/L.sol", 3), ("", "test/L.sol", 9)):
                json.dump(
                    {
                        "bytecode": {"object": "0x" + "00" * 40},
                        "deployedBytecode": {"object": LIBRARY_HEAD + "00" * n},
                        "metadata": meta(t),
                    },
                    open(os.path.join(root, "out", d, "L.sol", "L.json"), "w"),
                )
            assert library_sizes(root) == {"L": s(26, 40)}, library_sizes(root)
            os.environ["FOUNDRY_OUT"] = "out/release"  # controller call 21: the release build's own directory
            assert library_sizes(root) == {} and out_dir(root) == os.path.join(root, "out/release")
            os.environ.pop("FOUNDRY_OUT")

            def dump(obj, path):
                with open(path, "w") as fh:
                    json.dump(obj, fh)

            # ARCH-POS-0041: the files merged; a key in two files, a row outside its source directory's file
            assert src_dirs(root) == {"L": {"a"}, "C": {"a"}}
            b = os.path.join(root, "b")
            os.makedirs(b)
            dump({"_forms": {"L": "library"}, "L": 9}, os.path.join(b, "a.json"))
            dump({"_comment": "h"}, os.path.join(b, "_comment.json"))
            raw, where, errs = load_baseline(b)
            assert raw == {"_forms": {"L": "library"}, "L": 9, "_comment": "h"} and errs == [], (raw, errs)
            assert placement_errors(where, src_dirs(root)) == []
            dump({"L.init": 50_000, "_forms": {"L": "library"}}, os.path.join(b, "z.json"))
            raw, where, errs = load_baseline(b)
            assert errs == ["_forms.L: in a.json and z.json"], errs
            assert placement_errors(where, src_dirs(root)) == [
                "L.init: in z.json, its contract's source directory is a",
                "_forms.L: in z.json, its contract's source directory is a",
            ], placement_errors(where, src_dirs(root))
            old = os.path.join(root, "old.json")
            dump({"_forms": {"L": "library"}, "L": 9, "_comment": "h"}, old)
            os.remove(os.path.join(b, "z.json"))
            assert union(old, b)[0] == []
            dump({"_forms": {"L": "library"}, "L": 8}, os.path.join(b, "a.json"))
            assert union(old, b)[0] == ["L: 9 -> 8"], union(old, b)[0]
            # review X-2: the baseline is flat: a nested source directory's file is named with `/` -> `-` (src/a/n ->
            # a-n.json), the name the gate checks a row against; a directory in the baseline is refused by the one
            # checked loader (e2e.py reads through it; the forge reader looks rows up across the top-level files)
            os.makedirs(os.path.join(root, "src", "a", "n"))
            open(os.path.join(root, "src", "a", "n", "N.sol"), "w").close()
            os.makedirs(os.path.join(root, "out", "N.sol"))
            dump({}, os.path.join(root, "out", "N.sol", "N.json"))
            assert src_dirs(root)["N"] == {"a-n"}, src_dirs(root)
            dump({"N": 7}, os.path.join(b, "a-n.json"))
            raw, where, errs = load_baseline(b)
            assert errs == [] and raw["N"] == 7 and placement_errors(where, src_dirs(root)) == [], errs
            os.makedirs(os.path.join(b, "a"))
            dump({"M": 1}, os.path.join(b, "a", "n.json"))
            raw, where, errs = load_baseline(b)
            assert errs == ["a/: a directory in the baseline; its files are flat"] and "M" not in raw, errs
            # follow-up FC-1: an entry that is not `*.json` (a merge tool's `.orig`, a note) is refused too, as the
            # forge reader, which parses every file, would trip over it
            os.remove(os.path.join(b, "a", "n.json"))
            os.rmdir(os.path.join(b, "a"))
            with open(os.path.join(b, "a-n.json.orig"), "w") as fh:
                fh.write('{"N": 9}')
            raw, where, errs = load_baseline(b)
            assert errs == ["a-n.json.orig: not a .json file in the baseline"] and raw["N"] == 7, errs
        print("size gate self-test ok")
        sys.exit(0)
    sys.exit(main(sys.argv))
