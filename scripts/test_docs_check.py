#!/usr/bin/env python3
"""Self-test for docs_check.py: a temp docs tree with one entry, one doc, one alias (plan §3.4)."""

import shutil, subprocess, sys, tempfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "docs_check.py"
ENTRY = """# Decisions

## 1. Node — Job API

### NODE-JOB-0001 — Idempotency key
- old: R91 · status: current · owner: no · date: 2026-10-06 · normative: node/job-api.md#NODE-JOB-0001 · superseded-by: —

**Why.** Retries never duplicate.
"""
PART = '[[feature.part]]\ns = "–"\np = "–"\nb = "–"\na = "–"\n'  # a part of the feature table's data (C13)
DOC = '# Job API\n\n<a id="NODE-JOB-0001"></a>**NODE-JOB-0001** — Every job carries an idempotency key.\n\nSee [NODE-JOB-0001](job-api.md#NODE-JOB-0001) and [decisions](../decisions.md#node-job-0001--idempotency-key).\n'


def tree(doc=DOC):
    root = Path(tempfile.mkdtemp())
    (root / "history").mkdir()
    (root / "node").mkdir()
    (root / "history" / "ruling-ids.txt").write_text("R91\thistory/specs/x.md:1\n")
    (root / "decisions.md").write_text(ENTRY)
    (root / "node" / "job-api.md").write_text(doc)
    run(root, "--write")
    return root


def run(root, *args):
    return subprocess.run([sys.executable, str(SCRIPT), "--docs", str(root), *args], capture_output=True, text=True)


def check(root):
    return run(root, "check")


def main():
    r = check(tree())
    assert r.returncode == 0, r.stdout + r.stderr
    r = check(tree(DOC.replace('<a id="NODE-JOB-0001"></a>', "")))
    assert r.returncode == 1 and "C2" in r.stdout, r.stdout
    r = check(tree(DOC + "\nThe old rule R91 said so.\n"))
    assert r.returncode == 1 and "C4" in r.stdout, r.stdout
    r = check(tree(DOC + "\nOur Odoo client does this.\n"))
    assert r.returncode == 1 and "C9" in r.stdout, r.stdout
    r = check(tree(DOC + "\n[x](missing.md)\n"))
    assert r.returncode == 1 and "C6" in r.stdout, r.stdout
    r = check(tree(DOC + "\n```\n┌──┐\n│ x │──►\n└──┘\n```\n"))
    assert r.returncode == 1 and "C11" in r.stdout, r.stdout
    r = check(tree(DOC + "\n```text\n┌──┐\n│ x │──►\n└──┘\n```\n"))
    assert r.returncode == 0, r.stdout
    # audit/prompts/ is reference text, not a current doc: old and foreign ids pass there; the rest of audit/ is checked
    root = tree()
    (root / "audit" / "prompts").mkdir(parents=True)
    (root / "audit" / "prompts" / "prompt-x.md").write_text(
        "The old rule R91; NODE-ZZZ-99 on a branch; [x](missing.md)\n"
    )
    assert check(root).returncode == 0, check(root).stdout
    (root / "audit" / "README.md").write_text("The old rule R91.\n")
    r = check(root)
    assert r.returncode == 1 and "C4 audit/README.md" in r.stdout and "prompts" not in r.stdout, r.stdout
    # the split register (scripts/decisions_split.py): entries in decisions/<ID>.md, the index holds tables
    top = Path(tempfile.mkdtemp())
    shutil.copytree(tree(), top / "docs")
    (top / "docs" / "node" / "job-api.md").write_text(
        DOC.replace("../decisions.md#node-job-0001--idempotency-key", "../decisions.md#NODE-JOB-0001")
    )
    split = subprocess.run(
        [sys.executable, str(SCRIPT.parent / "decisions_split.py"), "--root", str(top)], capture_output=True, text=True
    )
    assert split.returncode == 0, split.stdout + split.stderr
    assert (top / "docs" / "decisions" / "NODE-JOB-0001.md").exists()
    r = run(top / "docs", "--write")
    r = check(top / "docs")
    assert r.returncode == 0, r.stdout
    assert "NODE-JOB-0001" in run(top / "docs", "resolve", "R91").stdout
    # facts: a key of the register is found in an entry file; the ledger (history) keeps its two-digit ids
    ledger = top / "docs" / "history" / "reorg" / "facts"
    ledger.mkdir(parents=True)
    old = ENTRY.split("\n\n", 2)[2].replace("JOB-0001", "JOB-0081").replace("R91", "—")
    old = old.replace("status: current", "status: superseded").replace(
        "superseded-by: —", "superseded-by: NODE-JOB-0001"
    )
    (top / "docs" / "decisions" / "NODE-JOB-0081.md").write_text(old)
    for key, sup, miss in (("duplicate", "81", 0), ("no such key", "81", 1), ("duplicate", "01", 1)):
        (ledger / "x.tsv").write_text(
            "fact_id\tsection\tkind\texcerpt\tkeys\tdisposition\thint\n"
            f"x.md:1\ts\tprose\te\t{key}\ttarget:decisions.md;superseded:NODE-JOB-{sup}\t\n"
        )
        r = run(top / "docs", "facts", "check")
        assert r.returncode == miss and f"{miss} miss(es)" in r.stdout, r.stdout
    (top / "docs" / "decisions" / "NODE-JOB-0001.md").write_text(
        ENTRY.replace("R91", "R91 nonsense").replace("status: current", "status: bogus")
    )
    assert check(top / "docs").returncode == 1
    root = tree()
    assert "NODE-JOB-0001" in run(root, "resolve", "R91").stdout
    assert "NODE-JOB-0001" in run(root, "resolve", "NODE-JOB-01").stdout  # an id written before the four-digit rule
    # C12: an unpadded anchored id in a git repo's tree fails check; padded passes
    g = Path(tempfile.mkdtemp())
    (g / "docs").mkdir()
    (g / "docs" / "a.md").write_text('<a id="CTR-UA-7"></a>**CTR-UA-7** x\n')
    subprocess.run(["git", "init", "-q", str(g)], check=True)
    subprocess.run(["git", "-C", str(g), "add", "docs/a.md"], check=True)
    r = run(g / "docs", "check")
    assert r.returncode == 1 and "C12" in r.stdout, r.stdout
    (g / "docs" / "a.md").write_text('<a id="CTR-UA-0007"></a>**CTR-UA-0007** x\n')
    assert "C12" not in run(g / "docs", "check").stdout
    # C13: the specs README's feature table is features_table.py's output; every spec is in a feature
    root = tree()
    sd = root / "superpowers" / "specs"
    sd.mkdir(parents=True)
    (root / "superpowers" / "plans").mkdir()
    (sd / "2026-01-01-x.md").write_text("# x\n")
    (root / "superpowers" / "plans" / "2026-01-02-x.md").write_text("# x plan\n")
    ft = SCRIPT.parent / "features_table.py"
    (sd / "README.md").write_text(
        "# Specs\n\n<!-- BEGIN feature-table (generated by scripts/features_table.py from features.toml) -->\n"
        "<!-- END feature-table -->\n\nAfter.\n"
    )
    data = (
        '[[feature]]\nname = "X"\nspecs = ["2026-01-01-x.md"]\nplans = ["2026-01-02-x.md"]\n'
        '[[feature.part]]\ns = "F✓C◐"\np = "F?C–"\nb = "branch x-build"\na = "–"\n'
    )
    (sd / "features.toml").write_text(data)
    w = subprocess.run([sys.executable, str(ft), "--docs", str(root)], capture_output=True, text=True)
    assert w.returncode == 0, w.stdout + w.stderr
    readme = (sd / "README.md").read_text()
    assert "spec Fable ✓ Codex ◐ · plan Fable ? Codex – · on branch `x-build` · not audited" in readme, readme
    assert readme.endswith("\n\nAfter.\n"), readme
    r = check(root)
    assert r.returncode == 0 and "C13" not in r.stdout, r.stdout  # positive control
    (sd / "README.md").write_text(readme.replace("Codex ◐", "Codex ✓"))  # a hand edit of the table
    r = check(root)
    assert r.returncode == 1 and "C13 the README's feature table differs" in r.stdout, r.stdout
    (sd / "README.md").write_text(readme)
    (sd / "2026-01-03-y.md").write_text("# y\n")  # a spec in no feature
    r = check(root)
    assert r.returncode == 1 and "C13 spec 2026-01-03-y.md is in no feature" in r.stdout, r.stdout
    (sd / "2026-01-03-y.md").unlink()
    (sd / "features.toml").write_text(data.replace('b = "branch x-build"', 'b = "merged"'))  # not a legend code
    r = check(root)
    assert r.returncode == 1 and "C13 X / : B 'merged' is not a code of the legend" in r.stdout, r.stdout
    (sd / "features.toml").write_text(data)
    assert check(root).returncode == 0
    # C13, groups (owner 2026-12-14): headings in the data's order; a group naming no feature, or out of order, refused
    z = '[[feature]]\nname = "Z"\nspecs = ["2026-01-01-x.md"]\n' + PART
    grp = lambda a, b: f'groups = [{{ name = "Core", first = "{a}" }}, {{ name = "Top", first = "{b}" }}]\n' + data + z
    (sd / "features.toml").write_text(grp("X", "Z"))
    w = subprocess.run([sys.executable, str(ft), "--docs", str(root)], capture_output=True, text=True)
    t = (sd / "README.md").read_text()
    assert w.returncode == 0 and check(root).returncode == 0, w.stdout + check(root).stdout  # the control
    assert t.index("### Core") < t.index("| **X**") < t.index("### Top") < t.index("| **Z**"), t
    for bad, msg in (
        (grp("X", "Nope"), "group Top: 'Nope' is not a feature"),
        (grp("Z", "X"), "groups: the first starts at the first feature"),
        ('groups = "x"\n' + data, "features.toml: groups is not a list of tables"),
        ('groups = [{ name = "Core" }]\n' + data, "features.toml: groups is not a list of tables"),
        (grp("X", "Z").replace('"Top"', '"T\\rop"'), "the name holds a line break"),
    ):
        (sd / "features.toml").write_text(bad)
        r = check(root)
        assert r.returncode == 1 and msg in r.stdout and "C13 " in r.stdout, r.stdout
        w = subprocess.run([sys.executable, str(ft), "--docs", str(root)], capture_output=True, text=True)
        assert w.returncode == 1 and msg in w.stdout and (sd / "README.md").read_text() == t, w.stdout
    (sd / "README.md").write_text(readme)
    (sd / "features.toml").write_text(data)
    assert check(root).returncode == 0
    # C13, review of 2026-12-14 (D-1, D-2): each negative beside the control above, the tree restored after it
    (sd / "notes.md").write_text("# an undated spec\n")  # D-2: every spec file counts, dated or not
    r = check(root)
    assert r.returncode == 1 and "C13 spec notes.md is in no feature" in r.stdout, r.stdout
    (sd / "notes.md").unlink()
    (sd / "features.toml").write_text(data.replace("2026-01-01-x.md", "2026-01-09-gone.md"))  # a missing link
    r = check(root)
    assert r.returncode == 1 and "C13 X: 2026-01-09-gone.md does not exist" in r.stdout, r.stdout
    tbl = readme[readme.index("<!-- BEGIN") : readme.index("\n\nAfter.")]
    stale = tbl.replace("Codex ◐", "Codex ✓")
    (sd / "features.toml").write_text(data)
    (sd / "README.md").write_text(readme + "\n" + stale + "\n")  # D-2: a second, hand-edited copy of the table
    r = check(root)
    assert r.returncode == 1 and "C13 the README needs exactly one feature-table marker pair" in r.stdout, r.stdout
    begin, end = tbl.splitlines()[0], tbl.splitlines()[-1]
    (sd / "README.md").write_text("# Specs\n\n" + end + "\n" + begin + "\n\nAfter.\n")  # D-2: the markers reversed
    w = subprocess.run([sys.executable, str(ft), "--docs", str(root)], capture_output=True, text=True)
    assert w.returncode == 1 and "exactly one feature-table marker pair" in w.stdout, w.stdout
    assert (sd / "README.md").read_text().endswith(begin + "\n\nAfter.\n")  # and nothing was written
    (sd / "README.md").write_text(readme)
    (sd / "features.toml").unlink()  # D-2: the README without its data is an error, not a pending note
    r = check(root)
    assert r.returncode == 1 and "C13 no superpowers/specs/features.toml" in r.stdout, r.stdout
    # D-1: a reference stays inside its root (the file named exists, outside it), also through a link
    (root.parent / (root.name + "-out.md")).write_text("# outside\n")
    for field, ref in (("rules", "../" + root.name + "-out.md"), ("specs", "../plans/2026-01-02-x.md")):
        (sd / "features.toml").write_text(data + f'[[feature]]\nname = "Y"\n{field} = ["{ref}"]\n' + PART)
        r = check(root)
        assert r.returncode == 1 and f"C13 Y: {ref} is outside its directory" in r.stdout, r.stdout
    (root / "node" / "out.md").symlink_to(root.parent / (root.name + "-out.md"))
    (sd / "features.toml").write_text(data + '[[feature]]\nname = "Y"\nrules = ["node/out.md"]\n' + PART)
    r = check(root)
    assert r.returncode == 1 and "C13 Y: node/out.md is outside its directory" in r.stdout, r.stdout
    (root / "node" / "out.md").unlink()
    (sd / "features.toml").write_text(data + '[[feature]]\nname = "Y"\nrules = ["node/job-api.md"]\n' + PART)
    w = subprocess.run([sys.executable, str(ft), "--docs", str(root)], capture_output=True, text=True)
    assert w.returncode == 0 and check(root).returncode == 0, w.stdout + check(root).stdout  # the control: inside docs/
    (sd / "README.md").write_text(readme)
    # D-1: bounded parsing (size, nesting) and a schema; a refusal by name, never a traceback, and no write on an error
    for bad, msg in (
        # the parser's own nesting refusal differs by Python (re-review 4, D-8): both names are permitted
        (data + "x = " + "[" * 5000 + "]" * 5000 + "\n", ("features.toml does not parse", "features.toml is nested")),
        (data + "#" * (1 << 20) + "\n", "features.toml is over"),
        ('feature = "x"\n', "features.toml: feature is not a list of tables"),
        (data.replace('specs = ["2026-01-01-x.md"]', "specs = [[1]]"), "X: specs is not a list of strings"),
        (data.replace('s = "F✓C◐"', "s = 1"), "X / : S is not a string"),
        ('[[feature]]\nname = "X"\nspecs = ["2026-01-01-x.md"]\n', "X: no part"),
        (data.replace('b = "branch x-build"', 'b = "merged"'), "X / : B 'merged' is not a code of the legend"),
    ):
        (sd / "features.toml").write_text(bad)
        r = check(root)
        msgs = msg if isinstance(msg, tuple) else (msg,)
        assert r.returncode == 1 and "Traceback" not in r.stderr, r.stdout + r.stderr
        assert any("C13 " + m in r.stdout for m in msgs), r.stdout
        w = subprocess.run([sys.executable, str(ft), "--docs", str(root)], capture_output=True, text=True)
        assert w.returncode == 1 and "Traceback" not in w.stderr, w.stdout + w.stderr
        assert any(m in w.stdout for m in msgs), w.stdout
        assert (sd / "README.md").read_text() == readme  # an invalid manifest never reaches the README
    (sd / "features.toml").write_text(data)
    assert check(root).returncode == 0
    # C13, re-review of 2026-12-14 (D-1): nesting bounded, a malformed value or reference refused by name
    gen = lambda: subprocess.run([sys.executable, str(ft), "--docs", str(root)], capture_output=True, text=True)
    for bad, msg in (
        (data + "[" + ".".join(["a"] * 1202) + "]\n", "features.toml is nested deeper than"),
        (data + "x = 1" + "0" * 5000 + "\n", "features.toml does not parse"),
        (data + '[[feature]]\nname = "Y"\nrules = ["a\\u0000b.md"]\n' + PART, "is outside its directory"),
    ):
        (sd / "features.toml").write_text(bad)
        for r in (check(root), gen()):
            assert r.returncode == 1 and msg in r.stdout and "Traceback" not in r.stderr, r.stdout + r.stderr
        assert (sd / "README.md").read_text() == readme
    # D-1: the manifest and the README are files of the specs directory themselves, never a link out of it
    out = root.parent / (root.name + "-out.md")
    (sd / "features.toml").unlink()
    out.write_text(data)
    (sd / "features.toml").symlink_to(out)
    for r in (check(root), gen()):
        assert r.returncode == 1 and "features.toml is not a file of the specs directory" in r.stdout, r.stdout
    (sd / "features.toml").unlink()
    (sd / "features.toml").write_text(data.replace("F✓C◐", "F✓C✓"))  # the table would change
    (sd / "README.md").unlink()
    out.write_text(readme)
    (sd / "README.md").symlink_to(out)
    for r in (check(root), gen()):
        assert r.returncode == 1 and "README.md is not a file of the specs directory" in r.stdout, r.stdout
    assert out.read_text() == readme  # nothing written through the link
    (sd / "README.md").unlink()
    (sd / "README.md").write_text(readme)
    # D-5: the document the generator would write is checked before the write (marker pair, size)
    end = "<!-- END feature-table -->"
    many = ", ".join(['"2026-01-01-x.md"'] * 52_000)  # the manifest under the bound, its table over it
    for bad, msg in (
        (data + '[[feature]]\nname = "Y"\nnote = "' + end + '"\n' + PART, "exactly one feature-table marker pair"),
        (data.replace('["2026-01-01-x.md"]', "[" + many + "]"), "the README would be over"),
    ):
        (sd / "features.toml").write_text(bad)
        w = gen()
        assert w.returncode == 1 and msg in w.stdout and "Traceback" not in w.stderr, w.stdout + w.stderr
        assert (sd / "README.md").read_text() == readme  # the refusal leaves the README as it was
    (sd / "features.toml").write_text(data)
    assert gen().returncode == 0 and check(root).returncode == 0  # the control
    # C13, re-review 2 of 2026-12-14. D-6: a line break in a cell (TOML's "\r" or "\n") is refused before the write:
    # a written "\r" reads back as a newline, so the next check would differ for ever
    cap = dict(capture_output=True, text=True)
    for esc in ("\\r", "\\n"):
        (sd / "features.toml").write_text(data + f'[[feature]]\nname = "Y"\nnote = "a{esc}b"\n' + PART)
        for r in (check(root), gen()):
            assert r.returncode == 1 and "Y: a cell holds a line break" in r.stdout, r.stdout + r.stderr
        assert (sd / "README.md").read_text() == readme
    # D-1: a file error is a named refusal, never a traceback (an overlong name; the README gone)
    (sd / "features.toml").write_text(data + '[[feature]]\nname = "Y"\nrules = ["' + "a" * 300 + '.md"]\n' + PART)
    for r in (check(root), gen()):
        assert r.returncode == 1 and "Traceback" not in r.stderr, r.stdout + r.stderr
        assert "cannot be read (OSError)" in r.stdout or ".md does not exist" in r.stdout, r.stdout
    assert (sd / "README.md").read_text() == readme
    (sd / "features.toml").write_text(data)
    (sd / "README.md").unlink()
    for r in (gen(), subprocess.run([sys.executable, str(ft), "--docs", str(root), "--check"], **cap)):
        assert r.returncode == 1 and "cannot be read (FileNotFoundError)" in r.stdout, r.stdout + r.stderr
    (sd / "README.md").write_text(readme)
    # D-1: the specs directory is a directory of the docs root: a link out of it is not its own trusted root
    real = root.parent / (root.name + "-specs")
    (sd / "features.toml").write_text(data.replace("F✓C◐", "F✓C✓"))  # the table would change
    sd.rename(real)
    sd.symlink_to(real, target_is_directory=True)
    for r in (check(root), gen()):
        assert r.returncode == 1 and "superpowers/specs is not a directory of the docs root" in r.stdout, r.stdout
    assert (real / "README.md").read_text() == readme  # nothing written through the link
    sd.unlink()
    real.rename(sd)
    (sd / "features.toml").write_text(data)
    assert gen().returncode == 0 and check(root).returncode == 0  # the control
    # C13, re-review 3 of 2026-12-14 (D-1): a refused specs directory is not read either (features.toml, the README),
    # in --check and in generation, and nothing is written; the control is the same tree without the link, above
    sys.path.insert(0, str(SCRIPT.parent))
    import contextlib, io, features_table

    (sd / "features.toml").write_text(data.replace("F✓C◐", "F✓C✓"))  # the table would change
    sd.rename(real)
    sd.symlink_to(real, target_is_directory=True)
    seen, read_text = [], Path.read_text
    Path.read_text = lambda p, *a, **k: (seen.append(p), read_text(p, *a, **k))[1]
    try:
        with contextlib.redirect_stdout(io.StringIO()) as o:
            errs, rc = features_table.check(root), features_table.main(["--docs", str(root)])
    finally:
        Path.read_text = read_text
    assert rc == 1 and len(errs) == 1 and "is not a directory of the docs root" in errs[0], (errs, o.getvalue())
    assert not seen and (real / "README.md").read_text() == readme, seen  # zero reads, zero writes
    sd.unlink()
    # D-1: a link loop is a named refusal, never a traceback: the specs directory, a file a feature names, --docs
    sd.symlink_to(sd)
    for r in (gen(), subprocess.run([sys.executable, str(ft), "--docs", str(root), "--check"], **cap)):
        assert r.returncode == 1 and "Traceback" not in r.stderr, r.stdout + r.stderr
        assert "superpowers/specs is not a directory of the docs root" in r.stdout, r.stdout
    assert "Traceback" not in check(root).stderr
    sd.unlink()
    real.rename(sd)
    (root / "node" / "loop.md").symlink_to(root / "node" / "loop.md")
    (sd / "features.toml").write_text(data + '[[feature]]\nname = "Y"\nrules = ["node/loop.md"]\n' + PART)
    for r in (check(root), gen()):
        assert r.returncode == 1 and "Y: node/loop.md is outside its directory" in r.stdout, r.stdout + r.stderr
        assert "Traceback" not in r.stderr, r.stderr
    assert (sd / "README.md").read_text() == readme
    (root / "node" / "loop.md").unlink()
    loop = root.parent / (root.name + "-loop")
    loop.symlink_to(loop)
    r = subprocess.run([sys.executable, str(ft), "--docs", str(loop), "--check"], **cap)
    assert r.returncode == 1 and "Traceback" not in r.stderr, r.stdout + r.stderr
    assert "the docs root cannot be read (OSError)" in r.stdout, r.stdout  # one name on every Python (D-8)
    loop.unlink()
    (sd / "features.toml").write_text(data)
    assert gen().returncode == 0 and check(root).returncode == 0  # the control
    # paths: the repo is the parent of --docs; only tracked files count, legacy/ is exempt
    repo = Path(tempfile.mkdtemp())
    (repo / "x" / "legacy").mkdir(parents=True)
    (repo / "docs").mkdir()
    home = "/ho" + "me/someone/"  # split: this file must pass the check itself
    (repo / "ok.txt").write_text("built in <repo>/x and ~/usr/Qt\n")
    (repo / "x" / "legacy" / "old.txt").write_text(home + "w\n")
    (repo / "untracked.txt").write_text(home + "w\n")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "ok.txt", "x/legacy/old.txt"], check=True)
    r = run(repo / "docs", "paths")
    assert r.returncode == 0, r.stdout
    for planted in (home + "w/scaas/runs/a.txt", "/tm" + "p/claude-1000/s/scratchpad", "/Use" + "rs/someone/x"):
        (repo / "log.txt").write_text("line one\nCompiling (" + planted + ")\n")
        subprocess.run(["git", "-C", str(repo), "add", "log.txt"], check=True)
        r = run(repo / "docs", "paths")
        assert r.returncode == 1 and "log.txt:2: machine path" in r.stdout and "legacy" not in r.stdout, r.stdout
    # consumer: no consumer name in the node's src/ and tests/; legacy/ and other directories are not scanned; the one
    # wire header passes, any other spelling of the name fails
    name = "Od" + "oo"  # split: this file is outside the scanned dirs, but keep it clean
    (repo / "scaas-node" / "src").mkdir(parents=True)
    (repo / "scaas-node" / "legacy").mkdir()
    (repo / "scaas-node" / "src" / "a.rs").write_text('.header("X-' + name + '-Database", db)\n')
    (repo / "scaas-node" / "legacy" / "old.rs").write_text("struct " + name + ";\n")
    (repo / "scaas-node" / "README.md").write_text(name + "\n")
    subprocess.run(["git", "-C", str(repo), "add", "scaas-node"], check=True)
    r = run(repo / "docs", "consumer")
    assert r.returncode == 0, r.stdout
    for planted in (
        "struct " + name + ";",
        'let x = "' + name.lower() + '19";',
        "// " + name.upper() + " X-" + name + "-Database",
    ):
        for d in ("scaas-node/src", "scaas-node/tests", "smartcontracts/ton/contracts", "smartcontracts/ton/tests"):
            (repo / d).mkdir(parents=True, exist_ok=True)
            (repo / d / "b.rs").write_text("fn f() {}\n" + planted + "\n")
            subprocess.run(["git", "-C", str(repo), "add", d], check=True)
            r = run(repo / "docs", "consumer")
            assert r.returncode == 1 and f"{d}/b.rs:2: consumer name" in r.stdout, r.stdout
            subprocess.run(["git", "-C", str(repo), "rm", "-q", "--cached", f"{d}/b.rs"], check=True)
            (repo / d / "b.rs").unlink()
    sys.path.insert(0, str(SCRIPT.parent))
    import docs_check as dc

    assert dc.expand("7.1–7.3, 9") == {"7.1", "7.2", "7.3", "9"} and dc.expand("10.0–10.x") == {"10"}
    assert dc.norm_num("3,000,000") == dc.norm_num("3 000 000") == "3000000" and dc.norm_num("2⁵⁴") == "2^54"
    print("test_docs_check: ok")


if __name__ == "__main__":
    main()
