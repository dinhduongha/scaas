#!/usr/bin/env python3
"""Self-test for id_pad.py: a temp repo with anchors, look-alikes, comments, strings and a data file, then three mutants
(each must be caught). Run: python3 scripts/test_id_pad.py"""

import subprocess, sys, tempfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "id_pad.py"
FILES = {
    "docs/a.md": '<a id="FAM-7"></a>**FAM-7** x. <a id="FAM-31a"></a> See [FAM-7](a.md#FAM-7) and (a.md#fam-7--title).\n'
    "Look-alikes: SHA-256, EIP-7702, ML-DSA-65, a-FAM-7, FAM-7-x, FAM-8, FAM-0007, FAM-31a, FAM-31.\n"
    "List: FAM-7 / -31a, FAM-7, -9 and -31a; FAM-7..31a, 33; FAM-7, 31a; SHA-256, -1.\n",
    "docs/history/old.md": "FAM-7 stays.\n",
    "x/legacy/old.rs": "// FAM-7 stays\n",
    "runs/r.txt": "FAM-7 stays\n",
    "x/runs/r.txt": "FAM-7 stays\n",
    "x/code.rs": '// FAM-7 in a comment\n/* FAM-7 /* nested */ FAM-31a */\nlet s = "FAM-7 in a string"; // FAM-7\n'
    'let r = r#"FAM-7 "raw" "#; let c = \'"\'; // FAM-7 after a char\n',
    "x/code.py": '"""FAM-7 docstring"""\nx = "FAM-7"  # FAM-7\ny = """\nFAM-7\n"""\n',
    "x/c.js": "assert.throws(f, /FAM-7 [/]/); // FAM-7\nconst d = 4 / 2; // FAM-7 a division is not a regex\n",
    "x/c.sol": "string constant S = 'FAM-7'; // FAM-7\n",
    "x/c.cjs": "assert.throws(f, /FAM-7/); // FAM-7\n",
    "x/p.sage": 'print("FAM-7")  # FAM-7\n',
    "x/p.txt": "FAM-7\n",
    "x/vectors/v.json": '{"note": "FAM-7"}\n',
}
WANT = {
    "docs/a.md": '<a id="FAM-0007"></a>**FAM-0007** x. <a id="FAM-0031a"></a> See [FAM-0007](a.md#FAM-0007) and (a.md#fam-0007--title).\n'
    "Look-alikes: SHA-256, EIP-7702, ML-DSA-65, a-FAM-7, FAM-7-x, FAM-8, FAM-0007, FAM-0031a, FAM-31.\n"
    "List: FAM-0007 / -0031a, FAM-0007, -9 and -0031a; FAM-0007..0031a, 33; FAM-0007, 31a; SHA-256, -1.\n",
    "x/code.rs": '// FAM-0007 in a comment\n/* FAM-0007 /* nested */ FAM-0031a */\nlet s = "FAM-7 in a string"; // FAM-0007\n'
    'let r = r#"FAM-7 "raw" "#; let c = \'"\'; // FAM-0007 after a char\n',
    "x/c.js": "assert.throws(f, /FAM-7 [/]/); // FAM-0007\nconst d = 4 / 2; // FAM-0007 a division is not a regex\n",
    "x/c.sol": "string constant S = 'FAM-7'; // FAM-0007\n",
    "x/c.cjs": "assert.throws(f, /FAM-7/); // FAM-0007\n",
    "x/p.sage": 'print("FAM-7")  # FAM-0007\n',
    "x/code.py": '"""FAM-0007 docstring"""\nx = "FAM-7"  # FAM-0007\ny = """\nFAM-7\n"""\n',
}
SAME = ("docs/history/old.md", "x/legacy/old.rs", "runs/r.txt", "x/runs/r.txt", "x/vectors/v.json", "x/p.txt")


def tree():
    root = Path(tempfile.mkdtemp())
    for f, t in FILES.items():
        (root / f).parent.mkdir(parents=True, exist_ok=True)
        (root / f).write_text(t)
    return root


def run(root, script, *args):
    return subprocess.run([sys.executable, str(script), "--root", str(root), *args], capture_output=True, text=True)


def verdict(script):
    """None if the script behaves as specified, else what went wrong."""
    root = tree()
    if run(root, script, "--check").returncode != 1:
        return "check passes on an unpadded tree"
    strings = root / "strings.md"
    r = run(root, script, "--strings", str(strings))
    if r.returncode != 0:
        return r.stderr
    for f, t in WANT.items():
        if (root / f).read_text() != t:
            return f"{f} wrong:\n{(root / f).read_text()}"
    for f in SAME:
        if (root / f).read_text() != FILES[f]:
            return f"{f} changed"
    s = strings.read_text()
    if s.count("[string]") != 8 or s.count("[data]") != 2:
        return "strings list wrong:\n" + s
    if run(root, script, "--check").returncode != 0:
        return "check fails after the run"
    before = {f: (root / f).read_text() for f in FILES}
    run(root, script)
    if any((root / f).read_text() != before[f] for f in FILES):
        return "not idempotent"
    return None


def mutant(src, a, b):
    d = Path(tempfile.mkdtemp())
    assert a in src, a
    (d / "id_pad.py").write_text(src.replace(a, b, 1))
    return d / "id_pad.py"


def main():
    err = verdict(SCRIPT)
    assert err is None, err
    src = SCRIPT.read_text()
    mutants = {
        "boundary dropped": ('TOK = re.compile(r"(?<![A-Za-z0-9-])("', 'TOK = re.compile(r"("'),
        "non-anchored family renamed": ("pad(t) if t in ids else None", "pad(t)"),
        "shorthand continuation not checked against the anchors": (
            'if new != old and pad(f"{fam}-{old}") in known:',
            "if new != old:",
        ),
        "string literal rewritten": (
            '        if mode == "data":\n            return True\n',
            '        if mode == "data":\n            return True\n        return False\n',
        ),
    }
    for name, (a, b) in mutants.items():
        assert verdict(mutant(src, a, b)) is not None, f"mutant not caught: {name}"
        print("mutant caught:", name)
    print("test_id_pad: ok")


if __name__ == "__main__":
    main()
