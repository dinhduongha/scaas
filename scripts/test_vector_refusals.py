#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Self-test of scripts/vector_refusals.py (RFP-0008: "its own test feeds it one list with a row stripped of its
outcome and requires the failure"; S6 §6's rows of the check): the tree passes; each change, one at a time, in a
scratch copy of the table's files fails with its point. Stdlib only."""

import copy
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vector_refusals as V  # noqa: E402


def tier_short(d):
    """derivations.json's refused row `tier/short`."""
    return next(r for r in d["viewKeyMalformed"] if r["name"] == "tier/short")


class VectorRefusals(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.vec = Path(self.tmp.name)
        for f in V.FILES:
            (self.vec / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(V.ROOT / "smartcontracts" / "vectors" / f, self.vec / f)
        self.clients = V.ROOT / "clients"

    def tearDown(self):
        self.tmp.cleanup()

    def edit(self, f, fn):
        doc = json.loads((self.vec / f).read_text())
        fn(doc)
        (self.vec / f).write_text(json.dumps(doc))

    def errs(self, table=V.TABLE):
        return V.check(self.vec, self.clients, table, V.FILES)

    def test_tree_passes(self):
        self.assertEqual(V.check(V.ROOT / "smartcontracts" / "vectors", self.clients, V.TABLE, V.FILES), [])
        self.assertEqual(self.errs(), [], "the scratch copy before any change")

    def test_row_stripped_of_its_outcome(self):
        self.edit("zether-pool/delivery.json", lambda d: d["sealing"]["requests"][0].pop("outcome"))
        self.assertIn("no outcome field 'outcome' (point 1)", "\n".join(self.errs()))

    def test_row_with_neither_or_both_of_its_fields(self):
        self.edit("zether-pool/derivations.json", lambda d: tier_short(d).pop("error"))
        self.assertIn("0 of the outcome fields ['error', 'accept'] (point 1)", "\n".join(self.errs()))
        self.edit("zether-pool/derivations.json", lambda d: tier_short(d).update(error="Argument", accept=True))
        self.assertIn("2 of the outcome fields ['error', 'accept'] (point 1)", "\n".join(self.errs()))

    def test_value_outside_the_vocabulary(self):
        self.edit("zether-pool/typed.json", lambda d: d["custody"]["checks"][0].update(outcome="not verified"))
        self.assertIn("outside its vocabulary (point 1)", "\n".join(self.errs()))
        self.edit("zether-pool/typed.json", lambda d: d["custody"]["checks"][0].update(outcome=False))
        self.assertIn("outside its vocabulary (point 1)", "\n".join(self.errs()))

    def test_list_not_in_its_file(self):
        self.edit("zether-pool/typed.json", lambda d: d["custody"].pop("attesting"))
        self.assertIn("zether-pool/typed.json custody.attesting: not in the file (point 2)", self.errs())

    def test_undeclared_list_with_a_refusal_name(self):
        self.edit("zether-pool/typed.json", lambda d: d.update(mustRefuse=[{"name": "x", "error": "Argument"}]))
        self.assertIn(
            "zether-pool/typed.json mustRefuse: a list with a refusal name, not in the table (point 3)", self.errs()
        )

    def test_reader_renamed(self):
        table = copy.deepcopy(V.TABLE)
        table[0]["readers"]["ua-go"] = "wallet/pool_test.go::TestPoolNoSuchReader"
        self.assertIn(
            "zether-pool/derivations.json viewKeyMalformed: ua-go: reader 'TestPoolNoSuchReader' does not"
            " occur in clients/ua-go/wallet/pool_test.go (point 4)",
            self.errs(table),
        )
        table[0]["readers"]["ua-go"] = ""
        self.assertIn("neither a reader test nor 'no entry point'", "\n".join(self.errs(table)))

    def test_reader_named_only_in_passing(self):
        # review C-7 (c): a name found inside another test's name (or a comment) is no reader: point 4 matches a definition
        table = copy.deepcopy(V.TABLE)
        table[0]["readers"]["ua-go"] = "wallet/pool_test.go::TestPoolDerivation"
        self.assertIn("reader 'TestPoolDerivation' does not occur", "\n".join(self.errs(table)))

    def test_commented_definition_is_no_reader(self):
        # zether-pool L3 re-review RR1-6: a definition inside a comment is no reader; the same line uncommented is one
        for text in (
            ("// fn read_rows() {}\n", ".rs"),
            ("# def read_rows():\n", ".py"),
            ("  /* void read_rows() */\n", ".c"),
            (" * fn read_rows()\n", ".rs"),
        ):
            self.assertFalse(V.defined("read_rows", *text), text)
        for text in (
            ("fn read_rows() {}\n", ".rs"),
            ("def read_rows():\n", ".py"),
            ("    func read_rows() {\n", ".go"),
        ):
            self.assertTrue(V.defined("read_rows", *text), text)

    def test_comment_regions_are_no_reader(self):
        # zether-pool L3 re-review RR2-5 (= FR2-2): a definition inside a multi-line block comment, after an inline `//`,
        # or inside a docstring is no reader; one beside a closed comment is
        for text in (
            ("/*\n fn read_rows() {}\n*/\n", ".rs"),
            ("let x = 1; // fn read_rows() {}\n", ".rs"),
            ('"""\ndef read_rows():\n"""\n', ".py"),
            ("'''\ndef read_rows():\n'''\n", ".py"),
        ):
            self.assertFalse(V.defined("read_rows", *text), text)
        for text in (("/* a note */ fn read_rows() {}\n", ".rs"), ("fn read_rows() {} // a note\n", ".rs")):
            self.assertTrue(V.defined("read_rows", *text), text)

    def test_full_custody_reader_removed(self):
        # zether-pool L3 re-review RR3-1: custody.checks' ua-rs reader is the test running every row (door_check_rows);
        # its definition removed from a scratch copy of the readers, the check is red
        clients = self.vec / "clients"
        for line in V.TABLE:
            for s, cell in [*line["readers"].items(), *((".", c) for c in line.get("others", ()))]:
                src = self.clients / s / cell.partition("::")[0]
                if not cell.startswith(V.NONE) and src.is_file():
                    (clients / s / src.relative_to(self.clients / s)).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(src, clients / s / src.relative_to(self.clients / s))
        self.assertEqual(V.check(self.vec, clients, V.TABLE, V.FILES), [], "the copy before the removal")
        f = clients / "ua-rs" / "tests" / "zether_pool_custody.rs"
        f.write_text(f.read_text().replace("fn door_check_rows(", "fn door_check_rows_gone("))
        self.assertIn(
            "zether-pool/typed.json custody.checks: ua-rs: reader 'door_check_rows' does not occur in"
            " clients/ua-rs/tests/zether_pool_custody.rs (point 4)",
            V.check(self.vec, clients, V.TABLE, V.FILES),
        )

    def test_strings_and_language_comments_are_no_reader(self):
        # zether-pool L3 re-review RR3-2 (= FR3-2): comments and strings by the file's language; a definition after a
        # string holding `//` is one
        for text, lang in (
            ("/* outer /* nested */ fn read_rows() {} */\n", ".rs"),
            ("x = 1 # def read_rows():\n", ".py"),
            ('let s = "fn read_rows() {}";\n', ".rs"),
            ('let s = r#"fn read_rows() {}"#;\n', ".rs"),
            ("const s = `function read_rows() {}`;\n", ".js"),
            ("s = 'def read_rows():'\n", ".py"),
            ('# test("read_rows")\n', ".txt"),
        ):
            self.assertFalse(V.defined("read_rows", text, lang), text)
        for text, lang in (
            ('let u = "https://x"; fn read_rows() {}\n', ".rs"),
            ("fn f<'a>(x: &'a str) {} fn read_rows() {}\n", ".rs"),
            ("let q = '\"'; fn read_rows() {}\n", ".rs"),
            ("test('read_rows gives every row', () => {});\n", ".js"),
            ('test("read_rows", () {});\n', ".dart"),
        ):
            self.assertTrue(V.defined("read_rows", text, lang), text)

    def test_closed_words_are_closed(self):
        # review C-7 (b): a list of words and named codes takes no other identifier
        self.edit("zether-pool/typed.json", lambda d: d["custody"]["checks"][0].update(outcome="verfied"))
        self.assertIn("outcome 'verfied' outside its vocabulary (point 1)", "\n".join(self.errs()))

    def test_delivery_rows_declared(self):
        # review C-7 (a): delivery.json's mixed list `rows` is a line of the table
        self.edit("zether-pool/delivery.json", lambda d: d["rows"][0].pop("result"))
        self.assertIn("zether-pool/delivery.json rows row empty: no outcome field 'result' (point 1)", self.errs())


if __name__ == "__main__":
    unittest.main()
