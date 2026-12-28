#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The send sites and the live fork gate (spec 2026-12-21-pq-kind-path KP-23, plan Task 2): every place outside legacy/
that broadcasts a forge script or sends a raw or signed transaction to an EVM chain is on exactly one list of
script/send_sites.json (`gated`, `calls only`, `no deploy target`), and every listed site still exists. A static scan,
no chain:
  python3 -I script/test_send_sites.py [case ...]      (from anywhere; default every case)
CI runs it in the always-on `docs` job (a send site may be added under any path) and in contract-evm-build's script tests.
UNAUDITED."""

import collections
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
LIST = os.path.join(HERE, "send_sites.json")
SELF = "smartcontracts/evm/script/test_send_sites.py"
LISTS = ("gated", "calls only", "no deploy target")

# The scan, listed once: a forge broadcast, cast's send, publish and create, forge create, the JSON-RPC send methods,
# alloy's and the node's send calls (the SDK sends through scaas-rpc's eth_sendRawTransaction), a JS `sendTransaction(`
# (review A-7). `cast mktx` only signs: its bytes reach a chain through one of these, which the scan finds.
PATTERNS = (
    r"--broadcast\b",
    r"\bcast send\b",
    r"\bcast publish\b",
    r"\bsendTransaction\(",
    r"\bforge create\b",
    r"eth_sendRawTransaction",
    r"eth_sendTransaction",
    r"send_raw_transaction",
    r"\bsend_transaction\(",
)
# The files a send can live in; Markdown, records (.txt) and configuration are no place that sends.
CODE = (".py", ".sh", ".rs", ".sol", ".js", ".mjs", ".cjs", ".ts")
# The other families' trees send to their own chains, never to an EVM chain (a send of theirs is no EVM send site).
OTHER_FAMILY = re.compile(r"^smartcontracts/(soroban|solana|near|algorand|move|ton|cosmos)/")
COMMENT = ("#", "//", "/*", "* ")
# A line that creates a contract: refused on `calls only` (a forge broadcast may create, so it counts too).
CREATES = re.compile(r"--create\b|\bforge create\b|with_deploy_code|--broadcast\b")


def tracked():
    out = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout
    return [p for p in out.split("\n") if p]


def in_scope(path):
    return (
        path.endswith(CODE)
        and "/legacy/" not in f"/{path}"
        and not path.startswith(("docs/", "vendor/"))
        and not OTHER_FAMILY.match(path)
        and path != SELF  # the scan's own patterns and fixtures
    )


def scan(patterns=PATTERNS, files=None):
    """{(path, stripped line): count} of every send site in the tree."""
    rx = re.compile("|".join(patterns))
    found = collections.Counter()
    for path in files if files is not None else tracked():
        if not in_scope(path):
            continue
        try:
            with open(os.path.join(ROOT, path), encoding="utf-8") as f:
                text = f.read()
        except (OSError, UnicodeDecodeError):
            continue
        for line in text.split("\n"):
            s = line.strip()
            if s.startswith(COMMENT) or s == "*" or not rx.search(s):
                continue
            found[(path, s)] += 1
    return found


def load(path=LIST):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def problems(found, book):
    """The refusals of the list against the scan, each a line naming the site."""
    bad = []
    seen = collections.defaultdict(list)
    for d in book.get("dirs", []):
        if d.get("list") not in LISTS or not d.get("reason"):
            bad.append(f"dir {d.get('dir')}: no list or no reason")
    for e in book["sites"]:
        key = (e["path"], e["line"])
        seen[key].append(e)
        if e.get("list") not in LISTS:
            bad.append(f"{e['path']}: {e['line']}: list {e.get('list')!r} is none of {LISTS}")
        elif e["list"] == "gated" and not e.get("entry"):
            bad.append(f"{e['path']}: {e['line']}: gated without the entry that gates it")
        elif e["list"] != "gated" and not e.get("reason"):
            bad.append(f"{e['path']}: {e['line']}: {e['list']} without its reason")
        if e.get("list") == "calls only" and CREATES.search(e["line"]):
            bad.append(f"{e['path']}: {e['line']}: on calls only, but the line creates a contract")
    # a listed directory is a path prefix from the repository root (review A-7: never a component at any depth)
    dirs = {d["dir"]: d for d in book.get("dirs", [])}
    for (path, line), n in sorted(found.items()):
        under = [c for c in dirs if path.startswith(c + "/")]
        lists = [e["list"] for e in seen.get((path, line), [])] + [dirs[c]["list"] for c in under]
        if not lists:
            bad.append(f"on no list: {path}: {line}")
        elif len(lists) > 1:
            bad.append(f"on {len(lists)} lists ({', '.join(lists)}): {path}: {line}")
        elif seen.get((path, line)) and seen[(path, line)][0].get("count", 1) != n:
            bad.append(f"count {seen[(path, line)][0].get('count', 1)} listed, {n} found: {path}: {line}")
    for (path, line), es in sorted(seen.items()):
        if len(es) > 1 and (path, line) not in found:
            bad.append(f"on {len(es)} lists: {path}: {line}")
        if (path, line) not in found:
            bad.append(f"listed site gone: {path}: {line}")
    return bad


# gated sites whose refusal test is another branch's to write: named here, never silently; none today (review V-8 gated
# the SDK's and the verifier service's harnesses on this branch)
ELSEWHERE = {}


def untested(book, root=ROOT, elsewhere=ELSEWHERE):
    """Every gated site names its refusal test as `<path>::<name>`, a file that exists and defines that name (a Rust `fn`
    or a Python `def`); the refusals, one line each."""
    bad = []
    for e in book["sites"]:
        if e.get("list") != "gated" or e["path"] in elsewhere:
            continue
        t = e.get("test", "")
        path, _, name = t.partition("::")
        if not path or not name:
            bad.append(f"{e['path']}: {e['line']}: gated without a refusal test (<path>::<name>)")
            continue
        try:
            text = open(os.path.join(root, path), encoding="utf-8").read()
        except OSError:
            bad.append(f"{e['path']}: {e['line']}: its test file {path} is missing")
            continue
        if not re.search(rf"\b(fn|def) {re.escape(name)}\b", text):
            bad.append(f"{e['path']}: {e['line']}: {path} defines no {name}")
    return bad


def gated_sites_name_a_test():
    """KP-23 (plan Task 6): every gated site of the list names a refusal test that exists; the checker refuses a site
    with none, a missing file, a name the file does not define, and passes one that is."""
    bad = untested(load())
    assert not bad, "\n".join(bad)
    site = {"path": "a/x.py", "line": "l", "list": "gated", "entry": "x"}
    me = f"{SELF}::gated_sites_name_a_test"
    assert untested({"sites": [dict(site, test=me)]}) == []
    assert "without a refusal test" in untested({"sites": [site]})[0]
    assert "is missing" in untested({"sites": [dict(site, test="no/such.py::t")]})[0]
    assert "defines no" in untested({"sites": [dict(site, test=f"{SELF}::no_such_case")]})[0]
    assert untested({"sites": [site]}, elsewhere={"a/x.py": "r"}) == []
    assert all(any(e["path"] == p for e in load()["sites"]) for p in ELSEWHERE), "an ELSEWHERE path left the list"
    assert ELSEWHERE == {}, "review V-8: every gated site names its own refusal test"


def tree_matches_list():
    """Each site of the tree on exactly one list, every listed site present (both ways)."""
    bad = problems(scan(), load())
    assert not bad, "\n".join(bad)


def refusals_each_way():
    """The checker refuses a site on no list, a site on two, a listed site gone, a creation on calls only."""
    f = {("a/x.py", 'rpc("eth_sendRawTransaction", raw)'): 1, ("b/y.sh", "forge create C"): 1}
    one = {"path": "a/x.py", "line": 'rpc("eth_sendRawTransaction", raw)', "count": 1, "list": "gated", "entry": "x"}
    two = {"path": "b/y.sh", "line": "forge create C", "count": 1, "list": "gated", "entry": "y"}
    assert problems(f, {"sites": [one, two]}) == []
    assert any(b.startswith("on no list: b/y.sh") for b in problems(f, {"sites": [one]}))
    dup = dict(two, list="no deploy target", reason="r")
    assert any(b.startswith("on 2 lists") for b in problems(f, {"sites": [one, two, dup]}))
    gone = {"path": "c/z.rs", "line": ".send_transaction(tx)", "count": 1, "list": "calls only", "reason": "r"}
    assert any(b.startswith("listed site gone: c/z.rs") for b in problems(f, {"sites": [one, two, gone]}))
    calls = dict(two, list="calls only", reason="r")
    assert any("creates a contract" in b for b in problems(f, {"sites": [one, calls]}))
    runs = {"dirs": [{"dir": "runs", "list": "no deploy target", "reason": "r"}], "sites": [one]}
    assert problems({("runs/q.sh", "cast send x"): 1, **{k: 1 for k in [("a/x.py", one["line"])]}}, runs) == []
    assert any(
        b.startswith("on 2 lists")
        for b in problems(
            {("runs/q.sh", "cast send x"): 1},
            dict(
                runs,
                sites=[{"path": "runs/q.sh", "line": "cast send x", "count": 1, "list": "calls only", "reason": "r"}],
            ),
        )
    )
    # review A-7: a `runs` directory elsewhere is no listed directory: its sender is on no list
    deep = {("a/runs/q.sh", "cast send x"): 1, ("a/x.py", one["line"]): 1}
    assert any(b.startswith("on no list: a/runs/q.sh") for b in problems(deep, runs))
    # and the scan finds `cast publish` and a JS `sendTransaction(`
    rx = re.compile("|".join(PATTERNS))
    assert rx.search('cast publish "$RAW"') and rx.search("await wallet.sendTransaction(tx)")
    assert not rx.search("eth_sendTransaction_x") or rx.search(
        "eth_sendTransaction"
    )  # the JSON-RPC name stays one pattern


def spec_sites_gated():
    """The spec's KP-23 senders found by the scan are on `gated`; its named `calls only` and `no deploy target` sites
    are where the spec puts them."""
    lists = collections.defaultdict(set)
    for e in load()["sites"]:
        lists[e["path"]].add(e["list"])
    for p in (
        "smartcontracts/scripts/deploy.sh",
        "smartcontracts/evm/script/pq_verifiers.py",
        "smartcontracts/evm/script/pqz/e2e.py",
        "smartcontracts/evm/script/pqz/public_wraps_e2e.py",
        "pqz-core/nethermind/chain/e2e.py",
        "smartcontracts/evm/script/onchain/run.sh",
        "smartcontracts/evm/script/onchain/zether.sh",
        "smartcontracts/evm/script/onchain/zetherpool.sh",
        "smartcontracts/evm/script/onchain/pqzkeys.sh",
        "smartcontracts/evm/script/onchain/wraplimits.sh",
        "smartcontracts/evm/script/onchain/rescue.sh",
        "smartcontracts/evm/script/onchain/pq.py",
        "smartcontracts/evm/script/onchain/sched.py",
        "smartcontracts/evm/script/onchain/mldsa_on_pqz.py",
        "smartcontracts/evm/script/deploy_pqchatstore.py",
        "scaas-node/tests/e2e.rs",
        "scaas-node/tests/e2e_ua_portable_soroban.rs",
        "scaas-node/tests/e2e_hedera.rs",
        "clients/scaas-sdk/tests/common/anvil.rs",
        "clients/pqchat-core/tests/common/chain.rs",
        "clients/pqvault-core/tests/e2e.rs",
        "scaas-pqz-verifier/tests/anvil.rs",
    ):
        assert lists[p] == {"gated"}, (p, lists[p])
    for p in (
        "clients/scaas-rpc/tests/anvil.rs",
        "docker/e2e.py",
        "scaas-node/src/submit.rs",
        "clients/scaas-rpc/src/evm.rs",
    ):
        assert lists[p] == {"calls only"}, (p, lists[p])
    for p in (
        "clients/scaas-sdk/tests/public_wraps.rs",
        "clients/scaas-sdk/tests/common/fake_chain.rs",
        "clients/scaas-cli/tests/common/registry_world.rs",
        "clients/scaas-rpc/tests/evm_fakes.rs",
        "smartcontracts/evm/script/test_pq_verifiers.py",
        "smartcontracts/evm/script/forkcheck.py",
    ):
        assert lists[p] == {"no deploy target"}, (p, lists[p])


def ci_runs_it_on_any_path():
    """CI runs this test in the `docs` job, which every changed path selects (a send site added under
    scaas-node/tests/ or clients/ alone runs it), not only in contract-evm-build."""
    sys.path.insert(0, os.path.join(ROOT, ".github"))
    import ci_changes  # noqa: E402

    for p in ("scaas-node/tests/e2e_new.rs", "clients/scaas-sdk/tests/x.rs", "docker/e2e.py", "runs/x.sh"):
        assert ci_changes.needed([p])["docs"], p
    with open(os.path.join(ROOT, ".github", "workflows", "ci.yml"), encoding="utf-8") as f:
        ci = f.read()
    m = re.search(r"\n  docs:\n(.*?)(?=\n  [a-z][a-z0-9-]*:\n)", ci, re.S)
    assert m, "no docs job in ci.yml"
    assert "python3 -I smartcontracts/evm/script/test_send_sites.py" in m.group(1), "the docs job does not run it"


def ci_runs_anvil_cases():
    """Review A-2: the refusal tests `send_sites.json` names for deploy.sh and script/onchain/'s shell entries are opt-in
    anvil cases (FORK_GATE_ANVIL=1); contract-evm-build's loop over script/test_*.py sets it, so they run on CI and do not
    print `skip`."""
    with open(os.path.join(ROOT, ".github", "workflows", "ci.yml"), encoding="utf-8") as f:
        ci = f.read()
    loop = [x for x in ci.split("\n") if "for t in script/test_*.py" in x]
    assert len(loop) == 1, "no single loop over script/test_*.py in ci.yml"
    assert 'FORK_GATE_ANVIL=1 python3 "$t"' in loop[0], loop[0].strip()


# review V-6: the chain step's gate is never skipped; the argument by which deploy.sh evm once told it the run was gated
# is gone, and no file passes it (the chain step ignores it: test_pq_verifiers.py cli_alone_gated)
GATE_PASSED = "--fork-gate-passed"
GATE_PASSED_OK = {
    "smartcontracts/evm/script/test_pq_verifiers.py",  # the case that shows it skips nothing
    "smartcontracts/evm/script/test_send_sites.py",  # this check
}


def no_gate_skip_argument():
    """`--fork-gate-passed` appears in no file but the two tests that name it: no entry passes a gate-skip argument."""
    users = {
        p
        for p in tracked()
        if in_scope(p)
        and "/runs/mutants/" not in f"/{p}"  # mutant definitions name it as a text to insert, never a caller
        and GATE_PASSED in open(os.path.join(ROOT, p), encoding="utf-8").read()
    }
    assert users <= GATE_PASSED_OK, sorted(users - GATE_PASSED_OK)


CASES = (
    tree_matches_list,
    gated_sites_name_a_test,
    no_gate_skip_argument,
    refusals_each_way,
    spec_sites_gated,
    ci_runs_it_on_any_path,
    ci_runs_anvil_cases,
)

if __name__ == "__main__":
    for t in CASES:
        if sys.argv[1:] and t.__name__ not in sys.argv[1:]:  # named cases only (the mutant runner's)
            continue
        t()
        print("ok", t.__name__)
    print("test_send_sites: ok")
