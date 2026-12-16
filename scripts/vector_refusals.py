#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The one table of the refusal lists, mixed lists and wrong-answer lists under smartcontracts/vectors/ (RFP-0008 of
docs/superpowers/specs/2026-12-08-refusal-parity.md), and its check. Stdlib only.

Usage: python3 scripts/vector_refusals.py --check [--vectors DIR] [--clients DIR]

The check fails when (RFP-0008 points 1-4):
1. a row of a refusal list or a mixed list lacks an outcome field its line names, or holds a value outside that field's
   vocabulary (a code is [A-Za-z][A-Za-z0-9_]*, optionally with one parenthesised argument);
2. a list of the table is not in its file;
3. a list with a refusal name (refus, reject, negativ, invalid, fail, error; any case) is not in the table, in the
   files the table covers (FILES);
4. a line names, for a signer, neither a reader test nor "no entry point", or a reader test that is not defined in
   that signer's tree (`<path under clients/<signer>/>::<name>`; the name found as a definition in that file: `def`,
   `fn`, `func`, `function`, `void` + name + `(`, `test(` + a quoted title starting with it, or a name of a CMake
   `foreach(t ...)` list of tests; a name inside another name or a comment is none).

Scope today (zether-pool L3 Task 26, controller call 26a): the lists of the zether-pool L3 layer. S6's own round adds
the lines of every other file and then widens FILES to the whole tree (outside legacy/). Its self-test:
scripts/test_vector_refusals.py. UNAUDITED tooling."""

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SIGNERS = (
    "ua-rs",
    "clientkeys",
    "ua-c",
    "ua-cxx",
    "ua-qt",
    "ua-cs",
    "ua-py",
    "ua-go",
    "ua-dart",
    "ua-dart-frb",
    "zether-prover",
)
NONE = "no entry point"
CODE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(\([^()]*\))?")
TRIPWIRE = re.compile(r"refus|reject|negativ|invalid|fail|error", re.I)


class _Absent:
    """The accepted marker "the field absent": one object, kept by copy.deepcopy (a copied table still matches it)."""

    def __deepcopy__(self, memo):
        return self


ABSENT = _Absent()


def vocab(codes=True, words=(), accepted=()):
    """An outcome field's vocabulary (RFP-0001): codes, a closed set of words, the accepted markers."""
    return {"codes": codes, "words": set(words), "accepted": set(accepted) if accepted is not ABSENT else {ABSENT}}


# ua-dart holds the builders, the digests and the display check only (ZAP-0076's Change of 2026-12-14, the one "no entry
# point" it allows): its readers of these lists are ua-dart-frb's. ua-qt's QML door is the free door (controller call
# 25n); the spend and view doors reach a Qt app through ua-cxx's C++ API compiled into ua-qt, whose readers of those
# lists run in ua-qt's own build (CMakeLists.txt: tst_pool_cxx, review D-2).
DART_NONE = NONE + " (builders, digests and the display check only; ua-dart-frb reads it)"
ZP_NONE = NONE + " (the pool's wallet calls are ua-rs')"


def readers(rs, ck, c, cxx, qt, cs, py, go, frb):
    """One column per signer (RFP-0004): `<path>::<name>` under clients/<signer>/, or "no entry point"."""
    return {
        "ua-rs": rs,
        "clientkeys": ck,
        "ua-c": c,
        "ua-cxx": cxx,
        "ua-qt": qt,
        "ua-cs": cs,
        "ua-py": py,
        "ua-go": go,
        "ua-dart": DART_NONE,
        "ua-dart-frb": frb,
        "zether-prover": ZP_NONE,
    }


_C, _PY, _GO, _QTC = "tests/test_vectors.py", "tests/test_pool.py", "wallet/pool_test.go", "CMakeLists.txt"
_CS, _CXX, _QT, _FRB = "Scaas.Ua.Tests/PoolTests.cs", "tests/pool_test.cpp", "tests/tst_pool.qml", "test/pool_test.dart"
_REQ = (
    f"{_C}::test_request_rows",
    f"{_PY}::test_request_rows",
    f"{_GO}::TestPoolDeliveryRows",
    f"{_CS}::DeliveryRows",
    f"{_CXX}::delivery_rows",
    f"{_QT}::test_delivery_rows",
    f"{_FRB}::delivery_rows",
)

# One line per list: file (under smartcontracts/vectors/), path (dotted keys), class, outcome fields (every one on every
# row, or with "one_of" exactly one of them on each row), readers.
TABLE = [
    {
        "file": "zether-pool/derivations.json",
        "path": "viewKeyMalformed",
        "class": "mixed",
        # a refused row names its code, an accepted row `accept: true`; one of the two on every row
        "fields": {"error": vocab(), "accept": vocab(codes=False, accepted=(True,))},
        "one_of": True,
        "readers": readers(
            "tests/zether_pool_view.rs::malformed_rows",
            "test/zether-pool-derive.test.js::the malformed wire forms and their accept twins (ZAP-0087)",
            f"{_C}::test_view_key_malformed_rows",
            f"{_CXX}::derivation_secret_rows",
            f"{_QTC}::derivation_secret_rows",
            f"{_CS}::DerivationSecretRows",
            f"{_PY}::test_view_key_malformed_rows",
            f"{_GO}::TestPoolDerivationSecretRows",
            f"{_FRB}::derivation_secret_rows",
        ),
    },
    {
        "file": "zether-pool/derivations.json",
        "path": "viewKeyImport",
        "class": "mixed",
        "fields": {"error": vocab(accepted=ABSENT)},
        "readers": readers(
            "tests/zether_pool_view.rs::import_rows",
            "test/zether-pool-derive.test.js::the import's rows (ZAP-0087; U-3, U-18)",
            f"{_C}::test_view_key_import_rows",
            f"{_CXX}::view_key_rows",
            f"{_QTC}::view_key_rows",
            f"{_CS}::ViewKeyRows",
            f"{_PY}::test_view_key_import_rows",
            f"{_GO}::TestPoolViewKeyRows",
            f"{_FRB}::view_key_rows",
        ),
    },
    {
        # ZAP-0055's length rule, the contract's (forge PoolDelivery.t.sol reads it): no wallet call takes a delivery's
        # well-formedness on its own; the openings' length rows are the wallet's (review C-7)
        "file": "zether-pool/delivery.json",
        "path": "rows",
        "class": "mixed",
        "fields": {"result": vocab(codes=False, words=("DeliveryMalformed",), accepted=("ok",))},
        "readers": {
            **readers(*([NONE + " (the contract's length rule; the wallet's lengths: sealing.openings)"] * 9)),
            "clientkeys": "test/zether-pool-delivery.test.js::well-formedness: the populated rows pass",
        },
    },
    {
        "file": "zether-pool/delivery.json",
        "path": "sealing.openings",
        "class": "mixed",
        "fields": {"outcome": vocab(accepted=("accept",))},
        "readers": readers(
            "tests/zether_pool_delivery.rs::opening_rows",
            "test/zether-pool-delivery.test.js::the openings: the right key opens",
            f"{_C}::test_opening_rows",
            f"{_CXX}::delivery_secret_rows",
            f"{_QTC}::delivery_secret_rows",
            f"{_CS}::DeliverySecretRows",
            f"{_PY}::test_opening_rows",
            f"{_GO}::TestPoolDeliverySecretRows",
            f"{_FRB}::delivery_secret_rows",
        ),
    },
    {
        "file": "zether-pool/delivery.json",
        "path": "sealing.requests",
        "class": "mixed",
        "fields": {"outcome": vocab(accepted=("accept",))},
        "readers": readers(
            "tests/zether_pool_wire.rs::request_rows",
            "test/zether-pool-delivery.test.js::the payment request and the resend",
            _REQ[0],
            _REQ[4],
            _REQ[5],
            _REQ[3],
            _REQ[1],
            _REQ[2],
            _REQ[6],
        ),
    },
    {
        "file": "zether-pool/delivery.json",
        "path": "sealing.resends",
        "class": "mixed",
        "fields": {"outcome": vocab(accepted=("accept",))},
        "readers": readers(
            "tests/zether_pool_wire.rs::resend_rows",
            "test/zether-pool-delivery.test.js::the payment request and the resend",
            f"{_C}::test_resend_rows",
            _REQ[4],
            _REQ[5],
            _REQ[3],
            f"{_PY}::test_resend_rows",
            _REQ[2],
            _REQ[6],
        ),
    },
    {
        # the cosigner's check: an answer (verified / notVerified) or a refusal (controller call 7c)
        "file": "zether-pool/typed.json",
        "path": "custody.checks",
        "class": "mixed",
        # closed: the two answers and the one refusal (review C-7)
        "fields": {"outcome": vocab(codes=False, words=("verified", "notVerified", "Argument"))},
        "readers": readers(
            "tests/zether_pool_custody.rs::cosigner_check_rows",
            "test/zether-pool-typed.test.js::custody: the cosigner's check gives every row's outcome",
            f"{_C}::test_custody_check_rows",
            f"{_CXX}::custody_rows",
            f"{_QT}::test_custody_rows",
            f"{_CS}::CustodyRows",
            f"{_PY}::test_custody_check_rows",
            f"{_GO}::TestPoolCustodyRows",
            f"{_FRB}::custody_rows",
        ),
    },
    {
        "file": "zether-pool/typed.json",
        "path": "custody.attesting",
        "class": "mixed",
        "fields": {"outcome": vocab(codes=False, words=("Argument",), accepted=("signed",))},
        "readers": readers(
            "tests/zether_pool_custody.rs::attesting_rows",
            # review C-8: clientkeys signs no attestation; its test compares the rows' names and outcomes with its own table
            NONE + " (no attesting call: the signers are ua-rs' and its wrappers')",
            f"{_C}::test_attesting_rows",
            f"{_CXX}::custody_attest_rows",
            f"{_QTC}::custody_attest_rows",
            f"{_CS}::CustodyAttestRows",
            f"{_PY}::test_attesting_rows",
            f"{_GO}::TestPoolCustodyAttestRows",
            f"{_FRB}::custody_attest_rows",
        ),
    },
    {
        # review C-6: the ASP calls' rows (L3 Task 2's duplicate-position refusal beside its twin), through poolAspTree
        "file": "zether-pool/trees.json",
        "path": "asp.rows",
        "class": "mixed",
        "fields": {"outcome": vocab(accepted=("accept",))},
        "readers": readers(
            "tests/zether_pool_cmd.rs::asp_rows_through_the_door",
            NONE + " (no ASP tree: the tree calls are ua-rs')",
            f"{_C}::test_asp_rows",
            f"{_CXX}::asp_rows",
            f"{_QT}::test_asp_rows",
            f"{_CS}::AspRows",
            f"{_PY}::test_asp_rows",
            f"{_GO}::TestPoolAspRows",
            f"{_FRB}::asp_rows",
        ),
    },
    {
        # the published-request check over the registry's storage words (Task 11b); clientkeys has no such check
        "file": "ua/payment_request_state.json",
        "path": "rows",
        "class": "mixed",
        "fields": {"outcome": vocab(accepted=("built",))},
        "readers": readers(
            "tests/zether_pool_published.rs::every_row_with_its_outcome",
            NONE + " (no published-request check over storage words)",
            f"{_C}::test_published_request_rows",
            f"{_CXX}::payment_rows",
            f"{_QT}::test_payment_rows",
            f"{_CS}::PaymentRows",
            f"{_PY}::test_published_request_rows",
            f"{_GO}::TestPoolPaymentRows",
            f"{_FRB}::payment_rows",
        ),
    },
]
FILES = sorted({line["file"] for line in TABLE})  # the tripwire's reach (controller call 26a)
CLASSES = ("refusal", "mixed", "wrong-answer", "not a refusal list")


def at(doc, path):
    for k in path.split("."):
        if not isinstance(doc, dict) or k not in doc:
            return None
        doc = doc[k]
    return doc


def lists(doc, path=()):
    """Every array of objects in a document, by its dotted path (arrays inside arrays: by their first element's keys)."""
    if isinstance(doc, dict):
        for k, v in doc.items():
            yield from lists(v, path + (k,))
    elif isinstance(doc, list):
        if doc and all(isinstance(r, dict) for r in doc):
            yield ".".join(path), doc
        for r in doc:
            yield from lists(r, path)


def defined(name, text):
    """`name` defined in `text` as a test: a function of that name, a test title starting with it, or a CMake test list
    entry (point 4); a line that starts as a comment (`//`, `#`, `/*`, `*`) defines nothing (re-review RR1-6), nor does a
    block comment, the rest of a line after `//`, or a triple-quoted string (re-review RR2-5), whichever opens first."""
    n = re.escape(name)
    text = re.sub(r"/\*[\s\S]*?\*/|//[^\n]*|\"\"\"[\s\S]*?\"\"\"|'''[\s\S]*?'''", "", text)
    text = "\n".join(x for x in text.splitlines() if not x.lstrip().startswith(("//", "#", "/*", "*")))
    return (
        re.search(rf"\b(def|fn|func|function|void)\s+{n}\s*\(", text) is not None
        or re.search(rf"""\btest\(\s*["']{n}""", text) is not None
        or re.search(rf"foreach\(t\b[^)]*\s{n}[\s)]", text) is not None
    )


def in_vocab(v, voc):
    if v in voc["accepted"] or (isinstance(v, str) and v in voc["words"]):
        return True
    return voc["codes"] and isinstance(v, str) and CODE.fullmatch(v) is not None


def check(vectors, clients, table=TABLE, files=None):
    errs = []
    files = files if files is not None else sorted({line["file"] for line in table})
    declared = {(line["file"], line["path"]) for line in table}
    docs = {f: json.loads((vectors / f).read_text()) for f in files}
    for line in table:
        f, p = line["file"], line["path"]
        where = f"{f} {p}"
        if line["class"] not in CLASSES:
            errs.append(f"{where}: class {line['class']!r}")
        rows = at(docs[f], p) if f in docs else None
        if not isinstance(rows, list):
            errs.append(f"{where}: not in the file (point 2)")
            continue
        if line["class"] not in ("refusal", "mixed"):
            continue
        for i, r in enumerate(rows):
            name = r.get("name", r.get("id", i)) if isinstance(r, dict) else i
            held = [f for f in line["fields"] if isinstance(r, dict) and f in r]
            if line.get("one_of") and len(held) != 1:
                errs.append(f"{where} row {name}: {len(held)} of the outcome fields {list(line['fields'])} (point 1)")
            for field, voc in line["fields"].items():
                v = r.get(field, ABSENT) if isinstance(r, dict) else ABSENT
                if v is ABSENT and line.get("one_of"):
                    continue
                if v is ABSENT and ABSENT not in voc["accepted"]:
                    errs.append(f"{where} row {name}: no outcome field {field!r} (point 1)")
                elif v is not ABSENT and not in_vocab(v, voc):
                    errs.append(f"{where} row {name}: {field} {v!r} outside its vocabulary (point 1)")
        for s in SIGNERS:
            cell = line["readers"].get(s, "")
            if cell.startswith(NONE):
                continue
            rel, _, test = cell.partition("::")
            src = clients / s / rel
            if not test or not src.is_file():
                errs.append(f"{where}: {s}: neither a reader test nor {NONE!r}: {cell!r} (point 4)")
            elif not defined(test, src.read_text()):
                errs.append(f"{where}: {s}: reader {test!r} does not occur in clients/{s}/{rel} (point 4)")
    for f, doc in docs.items():
        for p, _ in lists(doc):
            if TRIPWIRE.search(p.rsplit(".", 1)[-1]) and (f, p) not in declared:
                errs.append(f"{f} {p}: a list with a refusal name, not in the table (point 3)")
    return errs


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", required=True)
    ap.add_argument("--vectors", type=Path, default=ROOT / "smartcontracts" / "vectors")
    ap.add_argument("--clients", type=Path, default=ROOT / "clients")
    a = ap.parse_args()
    errs = check(a.vectors, a.clients, files=FILES)
    for e in errs:
        print(f"FAIL {e}")
    lines = len(TABLE)
    print(f"vector_refusals: {lines} lines, {len(FILES)} files, {len(errs)} errors")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
