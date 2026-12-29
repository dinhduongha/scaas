#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Python readers of chain-uids.json over a fixture table whose ethereum-hoodi row declares `pqPaths` (spec
2026-12-21-pq-kind-path KP-2's reader tests, plan Task 9; never the committed table): each gives for the other rows what
it gives for the committed one.
  - smartcontracts/vectors/chainuid/gen_chain_uid.py: its `--check` over the fixture equals the committed vector file;
  - script/chainuid/migrate_table.py: the same answer as on the committed table (nothing to migrate).
Not readers of the table (no code of theirs opens it): pqz-core/nethermind/chain/patch-chainspec.py (it names the
table in its docstring only) and clients/clientkeys (no file of its src/ or test/ opens it).
  python3 -I script/test_pq_paths_readers.py [<case>…]                          (from smartcontracts/evm)
UNAUDITED tooling."""

import contextlib
import io
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
EVM = os.path.abspath(os.path.join(HERE, ".."))
ROOT = os.path.abspath(os.path.join(EVM, "../.."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "chainuid"))
sys.path.insert(0, os.path.join(ROOT, "smartcontracts/vectors/chainuid"))

import deploybook as d  # noqa: E402

PQ = {
    "mldsa44": {"path": "cache"},
    "mldsa65": {"path": "precompile", "address": "0x" + "00" * 18 + "0b0b", "source": "the chain's precompile spec"},
    "mldsa87": {"path": "cache"},
    "fndsa512": {"path": "solidity"},
    "fndsa1024": {"path": "solidity"},
}
AT = '"key": "ethereum-hoodi",'


def fixture(text=None):
    """The committed table's text with ethereum-hoodi declaring PQ (`text`: that field's text, a mutant's malformed one)."""
    have = open(os.path.join(EVM, "chain-uids.json")).read()
    assert have.count(AT) == 1
    return have.replace(AT, AT + ' "pqPaths": ' + (text or json.dumps(PQ)) + ",", 1)


@contextlib.contextmanager
def table(text):
    """deploybook's table read from `text` (a temp dir), for the readers that go through it."""
    with tempfile.TemporaryDirectory() as t:
        with open(os.path.join(t, "chain-uids.json"), "w") as f:
            f.write(text)
        held, d.EVM = d.EVM, t
        try:
            yield t
        finally:
            d.EVM = held


def gen_chain_uid_same():
    """gen_chain_uid.py's rows over the fixture: its --check against the committed vector file passes."""
    import gen_chain_uid as gen  # noqa: PLC0415

    with table(fixture()):
        held = sys.argv
        sys.argv = ["gen_chain_uid.py", "--check"]
        try:
            with contextlib.redirect_stdout(io.StringIO()) as o:
                gen.main()
        finally:
            sys.argv = held
    assert o.getvalue().startswith("gen_chain_uid.py --check: ok"), o.getvalue()


def migrate_table_same():
    """migrate_table.py over the fixture answers as over the committed table."""
    import migrate_table as mt  # noqa: PLC0415

    def answer(text):
        with table(text) as t:
            cwd = os.getcwd()
            os.chdir(t)
            try:
                mt.main()
            except SystemExit as e:
                return str(e.code)
            finally:
                os.chdir(cwd)
        return "returned"

    want = answer(open(os.path.join(EVM, "chain-uids.json")).read())
    assert answer(fixture()) == want == "chain-uids.json already carries genesisHash: nothing to migrate", want


def fixture_is_read():
    """The fixture's row holds the declaration (the readers above saw it)."""
    with table(fixture()):
        r = next(r for r in d.rows() if r["key"] == "ethereum-hoodi")
    assert r["pqPaths"] == PQ


CASES = (fixture_is_read, gen_chain_uid_same, migrate_table_same)

if __name__ == "__main__":
    for c in CASES:
        if sys.argv[1:] and c.__name__ not in sys.argv[1:]:
            continue
        c()
        print("ok", c.__name__)
    print("test_pq_paths_readers: ok")
