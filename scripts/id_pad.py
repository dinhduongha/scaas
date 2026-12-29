#!/usr/bin/env python3
"""Pad every anchored rule id to four digits (owner 2026-12-06): FAM-7 -> FAM-0007, FAM-31a -> FAM-0031a. Stdlib only.

  id_pad.py                 rewrite the tree in place (idempotent: a second run changes nothing)
  id_pad.py --check         exit 1 if an unpadded anchored id still stands in scope (string-literal and data-file
                            hits are listed in the strings file, not changed, and never fail the check)
  id_pad.py --strings FILE  write the not-changed hits (file:line, the line, a hint) to FILE

What an id is: exactly an id anchored in a current doc, `<a id="FAM-N"></a>` under docs/ (not docs/history/) or the
heading `### FAM-N — title` of a register entry, with fewer than four digits. SHA-256, EIP-7702, ML-DSA-65, set names and version strings are never anchored, so they are
never touched. A token is renamed only when the whole token equals an anchored id (not preceded or followed by
[A-Za-z0-9-]); a heading-slug link fragment `#fam-n--title` moves with it.
Scope: every tracked text file except legacy/** and runs/** at any depth, docs/history/**, vendor/** and this script and its test.
In a code file (rs sol js cjs ts py sage go cs dart cpp h kt java swift qml ...) only comments are rewritten: an id inside a
string literal is listed. In a data file (json, jsonl, csv, tsv, txt) every hit is listed.

An open branch uses it like this: run it on the branch's own tree, commit, and only then merge dev, so both sides carry
identical text and the merge sees no conflict from the padding. Run it again after the merge to catch ids the merge
brought in (a rerun is safe). `scripts/decisions_split.py` follows the same rule.
"""

import argparse, bisect, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SELF = {"scripts/id_pad.py", "scripts/test_id_pad.py"}
ID_RE = re.compile(r"[A-Z][A-Z0-9]*(?:-[A-Z][A-Z0-9]*)*-(\d{1,4})([a-z]?)")
HEADING_RE = re.compile(r"^### (" + ID_RE.pattern + r") \u2014 ", re.M)  # a register entry of docs/decisions.md
ANCHOR_RE = re.compile(r'<a id="(' + ID_RE.pattern + r')"></a>')
# a whole token: not preceded or followed by [A-Za-z0-9-]; the optional letter suffix belongs to the id
TOK = re.compile(r"(?<![A-Za-z0-9-])(" + ID_RE.pattern + r")(?![A-Za-z0-9-])")
# a heading-slug fragment of a link: #ctr-ua-07--title (the slug of "CTR-UA-07 — title")
# a shorthand list of ids of one family after an anchored id: "FAM-7 / -31a", "FAM-7, -9 and -31a", "FAM-7..31a",
# "FAM-7\u202631a, 33": a number is an id only when family + number is anchored; a bare number (no hyphen) follows a
# strong separator (/ .. \u2026 \u2013 \u2014 to), or a comma / and / or once a strong one was seen
FIRST = re.compile(r"(?<![A-Za-z0-9-])([A-Z][A-Z0-9]*(?:-[A-Z][A-Z0-9]*)*)-(\d{1,4})([a-z]?)(?![A-Za-z0-9-])")
STRONG = re.compile(r"\s*(?:[/\u2026\u2013\u2014]|\.\.)\s*|\s+to\s+")
WEAK = re.compile(r"\s*,\s*|\s+(?:and|or)\s+")
NUM = re.compile(r"(-?)(\d{1,4}[a-z]?)(?![A-Za-z0-9-])")
FRAG = re.compile(r"(?<=#)([a-z][a-z0-9]*(?:-[a-z][a-z0-9]*)*-\d{1,3}[a-z]?)(?=--|[^a-z0-9-]|$)")
CODE = {
    "rs": "rs",
    "sol": "sol",
    "js": "js",
    "mjs": "js",
    "cjs": "js",
    "ts": "js",
    "tsx": "js",
    "jsx": "js",
    "qml": "js",
    "py": "py",
    "sage": "py",
    "go": "go",
    "cs": "c",
    "dart": "dart",
    "cpp": "c",
    "cc": "c",
    "cxx": "c",
    "c": "c",
    "h": "c",
    "hpp": "c",
    "kt": "c",
    "java": "c",
    "swift": "c",
}
DATA_EXT = {"json", "jsonl", "csv", "tsv", "txt"}  # txt: the recorded output of a program
EXCLUDED = ("docs/history/", "vendor/")


def pad(i):
    m = ID_RE.fullmatch(i)
    return i if not m else i[: m.start(1)] + m.group(1).zfill(4) + m.group(2)


def in_scope(f):
    return f not in SELF and not f.startswith(EXCLUDED) and not {"legacy", "runs"} & set(f.split("/")[:-1])


def files(root):
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True).stdout
        names = [n for n in out.decode().split("\0") if n]
    except (subprocess.CalledProcessError, FileNotFoundError):
        names = [p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]
    return [n for n in names if in_scope(n) and (root / n).is_file() and not (root / n).is_symlink()]


def read(p):
    try:
        with open(p, encoding="utf-8", newline="") as fh:
            return fh.read()
    except (UnicodeDecodeError, OSError):
        return None


def anchored(root):
    """Every anchored id of the current docs (docs/**.md, not docs/history/), padded or not: an `<a id>` anchor or the
    heading `### FAM-N — title` of a register entry (docs/decisions.md, docs/decisions/*.md)."""
    out = set()
    for p in sorted((root / "docs").rglob("*.md")) if (root / "docs").is_dir() else []:
        if p.relative_to(root).as_posix().startswith("docs/history/"):
            continue
        t = read(p) or ""
        out |= {m.group(1) for m in ANCHOR_RE.finditer(t)}
        if p.relative_to(root).as_posix() in ("docs/decisions.md",) or "/decisions/" in p.as_posix():
            out |= {m.group(1) for m in HEADING_RE.finditer(t)}
    return out


def is_docstring(text, i, j):
    """A Python triple-quoted string that is a whole statement opening a module or a block (def, class, if ...)."""
    ls = text.rfind("\n", 0, i) + 1
    le = text.find("\n", j)
    tail = text[j : len(text) if le < 0 else le].strip()
    if text[ls:i].strip() or (tail and not tail.startswith("#")):
        return False
    for line in reversed(text[:ls].split("\n")):
        line = line.strip()
        if line and not line.startswith("#"):
            return line.endswith(":")
    return True


def string_ranges(text, lang):
    """[(start, end)] of the string literals of a code file; comments and code stay outside."""
    n, i, out = len(text), 0, []
    line_c = "#" if lang == "py" else "//"
    block = lang != "py"
    nested = lang == "rs"
    chars_only = lang in (
        "rs",
        "go",
        "c",
    )  # (Solidity and JS use ' for strings)  # ' is a char literal (or a lifetime), never a string
    triple = lang in ("py", "dart", "c")
    while i < n:
        c = text[i]
        if text.startswith(line_c, i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if block and text.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if nested and text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            i = j
            continue
        if (
            lang == "rs"
            and c in "rb"
            and re.match(r'(?:br|r)#*"', text[i : i + 12])
            and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_"))
        ):
            m = re.match(r'(?:br|r)(#*)"', text[i:])
            end = '"' + m.group(1)
            j = text.find(end, i + m.end())
            j = n if j < 0 else j + len(end)
            out.append((i, j))
            i = j
            continue
        if lang == "c" and c == "R" and re.match(r'R"[^()\s]{0,16}\(', text[i:]):
            m = re.match(r'R"([^()\s]{0,16})\(', text[i:])
            end = ")" + m.group(1) + '"'
            j = text.find(end, i + m.end())
            j = n if j < 0 else j + len(end)
            out.append((i, j))
            i = j
            continue
        if c == "/" and lang == "js" and not text.startswith(("//", "/*"), i):
            prev = text[:i].rstrip()
            if not prev or prev[-1] in "(,=:[!&|?{};" or re.search(r"\b(?:return|typeof|case)$", prev):
                j, cls = i + 1, False
                while j < n and text[j] != "\n" and (cls or text[j] != "/"):
                    cls = (text[j] == "[") or (cls and text[j] != "]")
                    j += 2 if text[j] == "\\" else 1
                if j < n and text[j] == "/":  # a regex literal is a pattern: it matches text the program produces
                    out.append((i, j + 1))
                    i = j + 1
                    continue
        if c == "'" and chars_only:
            m = re.match(r"'(?:\\.[0-9a-fA-F{}]*|[^\\'\n])'", text[i : i + 14])
            i += m.end() if m else 1
            continue
        if c in "\"'`" and not (c == "`" and lang in ("rs", "py", "c", "dart")):
            if triple and text.startswith(c * 3, i):
                q = c * 3
            else:
                q = c
            verbatim = lang == "c" and c == '"' and i > 0 and text[i - 1] == "@"
            j = i + len(q)
            while j < n:
                if text[j] == "\\" and q != "`" and not verbatim:
                    j += 2
                    continue
                if verbatim and text.startswith('""', j):
                    j += 2
                    continue
                if text.startswith(q, j):
                    j += len(q)
                    break
                if len(q) == 1 and q != "`" and text[j] == "\n" and lang != "dart" and lang != "c":
                    break  # an unterminated single-line string: stop at the line end
                j += 1
            # a Python docstring (a triple-quoted string alone at the start of a line) is documentation
            if not (lang == "py" and len(q) == 3 and is_docstring(text, i, j)):
                out.append((i, j))
            i = j
            continue
        i += 1
    return out


def ext_of(f):
    name = f.rsplit("/", 1)[-1]
    return name.rsplit(".", 1)[-1] if "." in name else ""


def process(f, text, ids, known=frozenset()):
    """-> (new text, [(lineno, line, kind)], number of renames); kind is 'string' or 'data' for a hit that is listed, not changed."""
    e = ext_of(f)
    if e in DATA_EXT:
        mode, ranges = "data", []
    elif e in CODE:
        mode, ranges = "code", string_ranges(text, CODE[e])
    else:
        mode, ranges = "text", []
    starts = [r[0] for r in ranges]

    def protected(pos):
        if mode == "data":
            return True
        k = bisect.bisect_right(starts, pos) - 1
        return k >= 0 and ranges[k][0] <= pos < ranges[k][1]

    edits, listed = [], []
    for rx, conv in (
        (TOK, lambda t: pad(t) if t in ids else None),
        (FRAG, lambda t: pad(t.upper()).lower() if t.upper() in ids else None),
    ):
        for m in rx.finditer(text):
            nw = conv(m.group(1))
            if nw is None:
                continue
            if protected(m.start(1)):
                ln = text.count("\n", 0, m.start(1)) + 1
                listed.append((ln, text.split("\n")[ln - 1].rstrip("\r"), "data" if mode == "data" else "string"))
            else:
                edits.append((m.start(1), m.end(1), nw))
    for m in FIRST.finditer(text):  # the continuation numbers of a list whose first id is anchored
        fam, pos, strong = m.group(1), m.end(), False
        if pad(f"{fam}-{m.group(2)}{m.group(3)}") not in known:
            continue
        while True:
            sep = STRONG.match(text, pos)
            is_strong = sep is not None
            sep = sep or WEAK.match(text, pos)
            num = sep and NUM.match(text, sep.end())
            if not num or (not num.group(1) and not (is_strong or strong)):
                break
            old = num.group(2)
            strong = strong or is_strong
            new = pad(f"{fam}-{old}")[len(fam) + 1 :]
            at = num.start(2)
            if new != old and pad(f"{fam}-{old}") in known:  # a number that is no anchored id stays (the list goes on)
                if protected(at):
                    ln = text.count("\n", 0, at) + 1
                    listed.append((ln, text.split("\n")[ln - 1].rstrip("\r"), "data" if mode == "data" else "string"))
                else:
                    edits.append((at, at + len(old), new))
            pos = num.end()
    edits = sorted(set(edits))
    for s0, e0, nw in sorted(edits, reverse=True):
        text = text[:s0] + nw + text[e0:]
    return text, listed, len(edits)


def run(root, apply, strings_file):
    every = anchored(root)
    ids, known = {i for i in every if pad(i) != i}, {pad(i) for i in every}
    changed, listed_all, left, tokens = 0, [], 0, 0
    for f in files(root):
        text = read(root / f)
        if text is None:
            continue
        new, listed, k = process(f, text, ids, known)
        tokens += k
        for ln, line, kind in listed:
            listed_all.append((f, ln, line, kind))
        if new != text:
            left += 1
            if apply:
                with open(root / f, "w", encoding="utf-8", newline="") as fh:
                    fh.write(new)
                changed += 1
    if strings_file:
        with open(strings_file, "w", encoding="utf-8") as fh:
            fh.write("# Ids not changed (string literal in code, or a data file)\n\n")
            for f, ln, line, kind in listed_all:
                fh.write(f"- `{f}:{ln}` [{kind}] `{line.strip()[:200]}`\n")
    return ids, left, changed, listed_all, tokens


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--strings", metavar="FILE")
    ap.add_argument("--root", default=str(ROOT))
    a = ap.parse_args(argv)
    root = Path(a.root)
    ids, left, changed, listed, tokens = run(root, not a.check, a.strings)
    print(
        f"id_pad: {len(ids)} unpadded anchored ids; {left} files {'to change' if a.check else 'changed'}, {tokens} tokens; "
        f"{len(listed)} string/data hits listed, not changed"
    )
    if a.check and left:
        print("id_pad: FAIL: run scripts/id_pad.py")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
