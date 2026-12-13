#!/usr/bin/env python3
"""Split docs/decisions.md into one file per rule id plus an index (owner 2026-12-06). Stdlib only.

  decisions_split.py            write docs/decisions/<ID>.md for every entry still inline in docs/decisions.md, rewrite
                                every link `decisions.md#<ID>` (and the heading-slug and custom-anchor forms) to
                                `decisions/<ID>.md`, and regenerate the tables of the index (docs/decisions.md)
  decisions_split.py --check    exit 1 if docs/decisions.md still holds an entry body, a link still points to
                                `decisions.md#<ID>`, or the index and docs/decisions/ disagree; writes nothing

Layout: docs/decisions.md is the index (policy header, contents, one table per section: id, title, status, owner, link;
the generated alias index). An entry is the file docs/decisions/<ID>.md: its `### <ID> — <title>` heading with every line
up to the next entry, including its own `<a id>` anchors and custom anchors. Text that belongs to no entry (section
intros, a lone comment marker before a heading) stays in the index. A link inside a moved entry is re-based (`../`);
a link to another entry becomes a link to its file; a section link stays on the index.

Idempotent and rerunnable: a second run changes nothing. An open branch uses it like this: run it on the branch's own
tree, commit, and only then merge dev, so a new or edited entry of the branch lands in its own file and only an entry
that both sides changed conflicts. After a merge, run it again: an entry file without a row in the index gets its row
(placed by its id family), a row without a file is dropped, and a new entry written inline in decisions.md becomes a file.
A file that already exists with other content is never overwritten: the run stops and names it.
scripts/id_pad.py follows the same rule for ids.
"""

import argparse, posixpath, re, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import id_pad

ROOT = Path(__file__).resolve().parent.parent
ENTRY = re.compile(r"^### (" + id_pad.ID_RE.pattern + r") — (.*)$")
FENCE = re.compile(r"^\s*(```|~~~)")
TABLE_HEAD = "| Id | Title | Status | Owner |"
LINK = re.compile(r"\]\(([^)\s]+)\)")
SLUG = re.compile(r"^([a-z][a-z0-9]*(?:-[a-z][a-z0-9]*)*-\d{4}[a-z]?)(?:--.*)?$")
# a reference to the register from outside it: [<prefix>]decisions.md#<fragment>
EXT = re.compile(r"(?<![A-Za-z0-9_])((?:[A-Za-z0-9_.-]+/)*)decisions\.md#([A-Za-z0-9][A-Za-z0-9_-]*)")
HEADER_EDITS = [
    (
        "Entries whose `normative` is `decisions.md` are\nsystem-wide positions defined here.",
        "Entries whose `normative` is `decisions/<ID>.md` are\nsystem-wide positions defined in their own file.",
    ),
    (
        "Each entry is a `###` heading `<ID> — <title>`, a meta line",
        "Each entry is its own file `decisions/<ID>.md` (this page is the index: one table per section below), a `###`\nheading `<ID> — <title>`, a meta line",
    ),
    ("`<AREA>-<TOPIC>-<NN>`", "`<AREA>-<TOPIC>-<NNNN>`"),
    (
        "`01`–`79` are current or open, `80`–`99` superseded,",
        "`0001`–`0079` are current or open, `0080`–`0099` superseded,",
    ),
    (
        "Ids are never renumbered ([ARCH-POS-0007](decisions/ARCH-POS-0007.md)).",
        "Ids are never renumbered ([ARCH-POS-0007](decisions/ARCH-POS-0007.md)). New text writes four digits; an older form with fewer\n  digits (`ARCH-POS-13`) still resolves: `python3 scripts/docs_check.py resolve ARCH-POS-13`.",
    ),
    ("(`normative: decisions.md`)", "(`normative: decisions/<ID>.md#<ID>`)"),
]
HEADER_BULLET = (
    "- **A new entry is a new file** `decisions/<ID>.md`; `scripts/decisions_split.py` keeps the tables of this page and the\n"
    "  files in step (a branch runs it on its own tree before it merges dev)."
)


def fenced(lines):
    """Yield (index, line, in_fence)."""
    fence = False
    for i, line in enumerate(lines):
        if FENCE.match(line):
            fence = not fence
            yield i, line, True
        else:
            yield i, line, fence


def strip_blank(lines):
    a, b = 0, len(lines)
    while a < b and not lines[a].strip():
        a += 1
    while b > a and not lines[b - 1].strip():
        b -= 1
    return lines[a:b]


class Ctx:
    """What a link can point to: entry ids, the custom anchors an entry holds."""

    def __init__(self):
        self.ids, self.custom = set(), {}

    def add(self, eid, lines):
        self.ids.add(eid)
        for _, line, fence in fenced(lines):
            for a in re.findall(r'<a id="([^"]+)"></a>', line):
                if a != eid:
                    self.custom.setdefault(a, eid)

    def target(self, frag):
        """-> (entry id, anchor or '') for a fragment of decisions.md that names an entry, else None."""
        if frag in self.ids:
            return frag, ""
        if frag in self.custom:
            return self.custom[frag], frag
        m = SLUG.match(frag)
        if m and m.group(1).upper() in self.ids:
            return m.group(1).upper(), ""
        return None


def parse(text):
    """-> (header lines, sections); a section is a dict heading, intro, table, tail, entries [(id, lines)]."""
    lines = text.split("\n")
    heads = [i for i, line, f in fenced(lines) if not f and line.startswith("## ")]
    header = lines[: heads[0]]
    sections = []
    for n, h in enumerate(heads):
        end = heads[n + 1] if n + 1 < len(heads) else len(lines)
        body = lines[h + 1 : end]
        starts = [i for i, line, f in fenced(body) if not f and ENTRY.match(line)]
        starts = [
            i - 1 if i > 0 and body[i - 1] == f'<a id="{ENTRY.match(body[i]).group(1)}"></a>' else i for i in starts
        ]
        first = starts[0] if starts else len(body)
        pre, entries = body[:first], []
        for k, s in enumerate(starts):
            chunk = strip_blank(body[s : starts[k + 1] if k + 1 < len(starts) else len(body)])
            entries.append([chunk, ""])
        tail = []
        if entries:  # lone comment markers or anchors after the last entry belong to the index, before the next heading
            chunk = entries[-1][0]
            while (
                len(chunk) >= 2
                and re.fullmatch(r"<!--.*-->|<a id=\"[^\"]+\"></a>", chunk[-1])
                and not chunk[-2].strip()
            ):
                tail.insert(0, chunk.pop())
                chunk[:] = strip_blank(chunk)
        for e in entries:
            e[1] = ENTRY.match(next(x for x in e[0] if ENTRY.match(x))).group(1)
        table_at = next((i for i, x in enumerate(pre) if x == TABLE_HEAD), None)
        table = []
        if table_at is not None:
            j = table_at
            while j < len(pre) and pre[j].startswith("|"):
                j += 1
            table, tail = pre[table_at:j], strip_blank(pre[j:]) + tail
            pre = pre[:table_at]
        sections.append(
            {
                "heading": lines[h],
                "intro": strip_blank(pre),
                "table": table,
                "tail": tail,
                "entries": [(i, c) for c, i in entries],
            }
        )
    return header, sections


def meta(lines):
    m = next((x for x in lines[:5] if x.startswith("- old:")), "")
    kv = dict((p.split(":", 1) + [""])[:2] for p in m[2:].split(" · "))
    return {k.strip(): v.strip() for k, v in kv.items()}


def row(eid, lines):
    title = next(x for x in lines if ENTRY.match(x)).split(" — ", 1)[1].replace("|", "\\|")
    kv = meta(lines)
    return f"| [{eid}](decisions/{eid}.md) | {title} | {kv.get('status', '')} | {kv.get('owner', '')} |"


def relink_entry(lines, own, ctx):
    """Re-base the links of an entry moved from docs/decisions.md to docs/decisions/<own>.md; -> (lines, n links changed)."""
    out, n = [], 0

    def one(m):
        nonlocal n
        t = m.group(1)
        if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", t) or t.startswith("/"):
            return m.group(0)
        path, _, frag = t.partition("#")
        new = t
        if not path or posixpath.normpath(path) == "decisions.md":
            hit = ctx.target(frag) if frag else None
            if hit:
                eid, anchor = hit
                new = (f"#{anchor}" if eid == own else f"{eid}.md#{anchor}") if anchor else f"{eid}.md"
            elif not path:
                new = f"../decisions.md#{frag}" if frag else t
            else:
                new = f"../decisions.md#{frag}" if frag else "../decisions.md"
        else:
            new = posixpath.relpath(posixpath.normpath(posixpath.join("docs", path)), "docs/decisions") + (
                "#" + frag if frag else ""
            )
        if new != t:
            n += 1
        return f"]({new})"

    for _, line, fence in fenced(lines):
        out.append(line if fence else LINK.sub(one, line))
    # the meta line names the file that defines the rule
    for i, x in enumerate(out):
        if x.startswith("- old:"):
            out[i] = re.sub(
                r"normative: decisions\.md#(\S+)", lambda m: f"normative: decisions/{own}.md#{m.group(1)}", x
            )
            n += out[i] != x
            break
    return out, n


def rewrite_text(text, ctx, code_ext=None):
    """The external form: `<prefix>decisions.md#<fragment>` -> `<prefix>decisions/<ID>.md[#anchor]`; -> (text, n)."""
    skip = id_pad.string_ranges(text, id_pad.CODE[code_ext]) if code_ext else []
    edits = []
    for m in EXT.finditer(text):
        hit = ctx.target(m.group(2))
        if not hit or any(a <= m.start() < b for a, b in skip):
            continue
        eid, anchor = hit
        edits.append((m.start(), m.end(), f"{m.group(1)}decisions/{eid}.md" + (f"#{anchor}" if anchor else "")))
    for a, b, new in sorted(edits, reverse=True):
        text = text[:a] + new + text[b:]
    return text, len(edits)


def relink_index(lines, ctx):
    """Links of the index itself: `](#ID)`, `](#slug--of-an-entry)` -> `](decisions/ID.md)`."""

    def one(m):
        t = m.group(1)
        hit = ctx.target(t[1:]) if t.startswith("#") else None
        if not hit:
            return m.group(0)
        eid, anchor = hit
        return f"](decisions/{eid}.md" + (f"#{anchor}" if anchor else "") + ")"

    return [x if f else LINK.sub(one, x) for _, x, f in fenced(lines)]


def normal(line):
    line = LINK.sub("](X)", line)
    return re.sub(r"normative: \S+", "normative: N", line)


def run(root, check):
    docs = root / "docs"
    idx = docs / "decisions.md"
    ent_dir = docs / "decisions"
    text = idx.read_text(encoding="utf-8")
    header, sections = parse(text)
    inline = [(i, c) for s in sections for i, c in s["entries"]]
    files = {p.stem: p for p in sorted(ent_dir.glob("*.md"))} if ent_dir.is_dir() else {}
    ctx = Ctx()
    for eid, c in inline:
        ctx.add(eid, c)
    for eid, p in files.items():
        ctx.add(eid, p.read_text(encoding="utf-8").split("\n"))
    errs, written, links, lines_total, explained, unexplained = [], 0, 0, 0, 0, []
    new_files = {}
    for eid, c in inline:
        body, n = relink_entry(c, eid, ctx)
        links += n
        data = "\n".join(body) + "\n"
        old = files[eid].read_text(encoding="utf-8") if eid in files else None
        if old is not None and old != data:
            errs.append(f"docs/decisions/{eid}.md exists with other content: merge it by hand")
            continue
        new_files[eid] = data
        for a, b in zip(c, body):
            lines_total += 1
            if a == b:
                continue
            if normal(a) == normal(b):
                explained += 1
            else:
                unexplained.append((eid, a, b))
    # the index: header, then each section's intro, table, tail
    sec_of = {}
    for n, s in enumerate(sections):
        for r in s["table"][2:]:
            m = re.match(r"\| \[([^\]]+)\]", r)
            if m:
                sec_of[m.group(1)] = n
        for eid, _ in s["entries"]:
            sec_of[eid] = n
    fam = {}
    for eid, n in sec_of.items():
        fam.setdefault(re.sub(r"-\d+[a-z]?$", "", eid), n)
    all_ids = {**{i: None for i in files}, **{i: None for i in new_files}}
    for eid in sorted(all_ids, key=lambda x: [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", x)]):
        if eid not in sec_of:
            f = re.sub(r"-\d+[a-z]?$", "", eid)
            if f in fam:
                sec_of[eid] = fam[f]
            else:
                errs.append(f"docs/decisions/{eid}.md: no section of this id family in the index; add its row by hand")
    texts = {}
    for eid in all_ids:
        if eid in new_files:
            texts[eid] = new_files[eid].rstrip("\n").split("\n")
        else:
            texts[eid] = files[eid].read_text(encoding="utf-8").rstrip("\n").split("\n")
    out = relink_index(header, ctx)
    htext = "\n".join(out)
    for old, new in HEADER_EDITS:
        htext = htext if new in htext else htext.replace(old, new)
    if "decisions_split.py" not in htext:
        htext = re.sub(
            r"(\n- \*\*Source\*\* lines[^\n]*(?:\n  [^\n]*)*)",
            lambda m: m.group(1) + "\n" + HEADER_BULLET,
            htext,
            count=1,
        )
    out = htext.split("\n")
    for n, s in enumerate(sections):
        ids = []
        seen = set()
        for r in s["table"][2:]:
            m = re.match(r"\| \[([^\]]+)\]", r)
            if m and m.group(1) in all_ids and m.group(1) not in seen:
                ids.append(m.group(1))
                seen.add(m.group(1))
        for eid, _ in s["entries"]:
            if eid not in seen and eid in all_ids:
                ids.append(eid)
                seen.add(eid)
        extra = [e for e in all_ids if sec_of.get(e) == n and e not in seen]
        ids += sorted(extra, key=lambda x: [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", x)])
        block = [s["heading"], ""]
        intro = relink_index(s["intro"], ctx)
        block += intro + ([""] if intro else [])
        if ids:
            block += [TABLE_HEAD, "|---|---|---|---|"] + [row(i, texts[i]) for i in ids]
        if s["tail"]:
            block += [""] + s["tail"]
        out += block + [""]
    index = "\n".join(out).rstrip("\n") + "\n"
    for old, new in HEADER_EDITS:  # the same wording edits reach a section intro
        index = index if new in index else index.replace(old, new)
    # external links
    pending = 0
    changed = []
    for f in id_pad.files(root):
        if f == "docs/decisions.md" or f.startswith("docs/decisions/"):
            continue
        t = id_pad.read(root / f)
        if t is None or "decisions.md#" not in t:
            continue
        e = id_pad.ext_of(f)
        new, k = rewrite_text(t, ctx, e if e in id_pad.CODE else None) if e not in id_pad.DATA_EXT else (t, 0)
        if k:
            pending += k
            changed.append((f, new))
    if check:
        bad = []
        if inline:
            bad.append(f"{len(inline)} entries still inline in docs/decisions.md")
        if pending:
            bad.append(f"{pending} links still point to decisions.md#<ID>")
        if index != text:
            bad.append("the index tables are out of step with docs/decisions/")
        bad += errs
        for b in bad:
            print("decisions_split: " + b)
        print(f"decisions_split --check: {len(files)} entry files, {len(bad)} problem(s)")
        return 1 if bad else 0
    if errs:
        for e in errs:
            print("decisions_split: " + e)
        return 1
    ent_dir.mkdir(exist_ok=True)
    for eid, data in new_files.items():
        if eid not in files:
            (ent_dir / f"{eid}.md").write_text(data, encoding="utf-8")
            written += 1
    if index != text:
        idx.write_text(index, encoding="utf-8")
    for f, new in changed:
        with open(root / f, "w", encoding="utf-8", newline="") as fh:
            fh.write(new)
    print(
        f"decisions_split: {len(inline)} entries split, {written} files written ({len(all_ids)} in docs/decisions/), "
        f"{links} links re-based inside entries, {pending} links rewritten in {len(changed)} other files"
    )
    if inline:
        print(
            f"decisions_split: entry lines {lines_total}: {lines_total - explained - len(unexplained)} identical, "
            f"{explained} differing only in a link or the normative path, {len(unexplained)} unexplained"
        )
        for e in unexplained[:20]:
            print("  unexplained:", e)
    return 0


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--root", default=str(ROOT))
    a = ap.parse_args(argv)
    return run(Path(a.root), a.check)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
