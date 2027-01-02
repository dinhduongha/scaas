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
   `foreach(t ...)` list of tests; a name inside another name, a comment or a string is none, by the file's language).
   A list whose readers are not signers names them in `others`, checked the same way under clients/.

Scope today: the lists of the zether-pool L3 layer (its Task 26, controller call 26a) and of the pqz-pool L3 layer (its
Task 25). S6's own round adds the lines of every other file and then widens FILES to the whole tree (outside legacy/).
Its self-test: scripts/test_vector_refusals.py. UNAUDITED tooling."""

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
_WIRE_NONE = NONE + " (the verifier service's door; the line's `others` read it)"
_FILE_NONE = NONE + " (the records alone, `asp`; the bytes are the SDK's, the line's `others`)"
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

# pqz-pool L3 Task 25 (P-8, P-22): the PQZ pool's readers. ua-py runs ua-c's own reader (its class `PqzPool` on this
# binding's door); ua-qt the C++ readers in its own build; ua-dart has no call for these lists (its own readers, of the
# typed rows, the digests and the display check, are in docs/clients/ua-libraries.md). A binding's build links one pool
# set and refuses another's token (PqzSetMismatch): a set's rows are its own build's. Every wrapper's tests build _SET; CI
# also runs ua-c's, ua-cxx's and ua-dart-frb's readers over a build at each other set (.github/workflows/ci.yml).
_QC, _QCXX, _QCS = "tests/pqz_pool_rows.py", "tests/pqz_pool_rows.hpp", "Scaas.Ua.Tests/PqzPoolTests.cs"
_QGO, _QFRB = "wallet/pqz_pool_test.go", "test/pqz_pool_test.dart"
_SET = "n2304-kmax4096"


def pqz_wrappers(name):
    """The wrappers' readers of `name` (snake case), in [`readers`]' order from ua-c on."""
    camel = "".join(w.capitalize() for w in name.split("_"))
    return (
        f"{_QC}::test_{name}",
        f"{_QCXX}::pqz_{name}",
        f"{_QTC}::pqz_{name}",
        f"{_QCS}::Pqz{camel}",
        f"../ua-c/{_QC}::test_{name}",
        f"{_QGO}::TestPqzPool{camel}",
        f"{_QFRB}::{name}",
    )


def pqz_at(set_, name):
    """[`pqz_wrappers`] at the set every wrapper's build links; at another, the three readers CI builds there."""
    c, cxx, qt, cs, py, go, frb = pqz_wrappers(name)
    none = NONE + f" (this set's build only; this wrapper's tests build {_SET})"
    return (c, cxx, qt, cs, py, go, frb) if set_ == _SET else (c, cxx, none, none, none, none, frb)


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
            # re-review RR3-1: the reader running all 25 rows through the door (`cosigner_check_rows`, the API's, skips
            # the two `structures/` rows an `MsigAt` cannot express, by name and count)
            "tests/zether_pool_custody.rs::door_check_rows",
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
        # zether-pool L6 Task 25a (ABS-0016, ZTX-0032): the auditor's read of an entry, each refused row beside the accepted
        # row of `auditorRead` it differs from (`twin`); every reader runs both lists
        "file": "zether/state.json",
        "path": "auditorReadRefused",
        "class": "refusal",
        "fields": {"error": vocab(codes=False, words=("UAArgument",))},
        "readers": {
            "ua-rs": "tests/facade_zether_state.rs::auditor_read_answers_or_refuses_its_rows",
            "clientkeys": NONE + " (no Zether decryption on raw words: the words commands are zether-prover's)",
            "ua-c": f"{_C}::test_words_commands_on_the_forge_rows",
            "ua-cxx": "tests/wallet_test.cpp::zether_words",
            "ua-qt": NONE + " (its tests run no words command; its C++ calls are ua-cxx's)",
            "ua-cs": "Scaas.Ua.Tests/WalletTests.cs::ZetherWordsOnTheForgeRows",
            "ua-py": "tests/test_wallet.py::test_words_commands_on_the_forge_rows",
            "ua-go": "wallet/wallet_test.go::TestZetherWordsOnTheForgeRows",
            "ua-dart": NONE + " (builders, digests and the display check only; ua-dart-frb reads it)",
            "ua-dart-frb": "test/wallet_test.dart::zether_words",
            "zether-prover": "tests/state.rs::auditor_read_answers_or_refuses_its_rows",
        },
    },
    {
        # SAU-0038, SAU-0074: the readers of a payment with a second auditor (`cmd`), each refused row beside the accepted row of
        # `reads` it differs from (`twin`); every reader runs both lists
        "file": "zether/state_second_auditor.json",
        "path": "refused",
        "class": "refusal",
        "fields": {"error": vocab(codes=False, words=("UAArgument",))},
        "readers": {
            "ua-rs": "tests/facade_zether_state.rs::second_auditor_reads_answer_or_refuse_their_rows",
            "clientkeys": NONE + " (no Zether decryption on raw words: the words commands are zether-prover's)",
            "ua-c": f"{_C}::test_words_commands_on_the_forge_rows",
            "ua-cxx": "tests/wallet_test.cpp::zether_words",
            "ua-qt": NONE + " (its tests run no words command; its C++ calls are ua-cxx's)",
            "ua-cs": "Scaas.Ua.Tests/WalletTests.cs::ZetherWordsOnTheForgeRows",
            "ua-py": "tests/test_wallet.py::test_words_commands_on_the_forge_rows",
            "ua-go": "wallet/wallet_test.go::TestZetherWordsOnTheForgeRows",
            "ua-dart": NONE + " (builders, digests and the display check only; ua-dart-frb reads it)",
            "ua-dart-frb": "test/wallet_test.dart::zether_words",
            "zether-prover": "tests/state_second.rs::contract_written_rows",
        },
    },
    {
        # pqz-pool L3 Task 3 (PQP-0126): the view key import's refusals beside their accept twins, one file for every pool
        # build; the wrappers reach the pool through ua-c's pool door (controller call 3)
        "file": "pqz-pool/viewkeys.json",
        "path": "viewKeyMalformed",
        "class": "mixed",
        "fields": {"error": vocab(), "accept": vocab(codes=False, accepted=(True,))},
        "one_of": True,
        "readers": readers(
            "tests/pqz_pool_viewkey.rs::viewkey_refusals",
            "test/pqz-pool-forms.test.js::the malformed view keys and their accept twins",
            *pqz_wrappers("view_key_rows"),
        ),
    },
    *[
        # pqz-pool L3 Task 5 (PQP-0115): the payment request, its bundle and the resend, each malformed form beside its
        # accept twin, per pool set (a_k's q and the bundle's key length are the set's)
        {
            "file": f"pqz-pool/{s}/requests.json",
            "path": path,
            "class": "mixed",
            "fields": {"error": vocab(), "accept": vocab(codes=False, accepted=(True,))},
            "one_of": True,
            "readers": readers(
                "tests/pqz_pool_wire.rs::wire_refusals",
                "test/pqz-pool-forms.test.js::the payment request and resend forms",
                *pqz_at(s, "wire_rows"),
            ),
        }
        for s in ("n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384")
        for path in ("requests", "resends")
    ],
    *[
        # pqz-pool L3 Task 8 (PQP-0081): the delivery's open and the creator memo's, each malformed form beside its accept
        # twin, per pool set
        {
            "file": f"pqz-pool/{s}/delivery.json",
            "path": path,
            "class": "mixed",
            "fields": {"error": vocab(), "accept": vocab(codes=False, accepted=(True,))},
            "one_of": True,
            "readers": readers(
                "tests/pqz_pool_delivery.rs::delivery_refusals",
                title,
                *pqz_at(s, "delivery_rows"),
            ),
        }
        for s in ("n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384")
        for path, title in (
            ("deliveries", "test/pqz-pool-delivery.test.js::the deliveries, every row with its outcome"),
            ("memos", "test/pqz-pool-delivery.test.js::the creator memos, every row with its outcome"),
        )
    ],
    *[
        # pqz-pool L3 Task 10 (PQP-0038): an ASP's list, each refused one beside its accept twin, per pool set
        {
            "file": f"pqz-pool/{s}/trees.json",
            "path": "asp",
            "class": "mixed",
            "fields": {"error": vocab(), "accept": vocab(codes=False, accepted=(True,))},
            "one_of": True,
            "readers": readers(
                "tests/pqz_pool_tree.rs::asp_rows",
                "test/pqz-pool-trees.test.js::the ASP lists, every row with its outcome",
                *pqz_at(s, "asp_rows"),
            ),
        }
        for s in ("n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384")
    ],
    *[
        # pqz-pool L6 Task 22 (PQP-0038): the same list as the bytes its ASP publishes, each refused form beside its accept
        # twin, per pool set; no signer takes the bytes, their one reader is the SDK's, over the build's set
        {
            "file": f"pqz-pool/{s}/trees.json",
            "path": "aspFile",
            "class": "mixed",
            "fields": {
                "error": vocab(codes=False, words=("AspListRefused",)),
                "accept": vocab(codes=False, accepted=(True,)),
            },
            "one_of": True,
            "readers": {r: _FILE_NONE for r in SIGNERS},
            "others": ("scaas-sdk/src/confidential/pqz_pool/rows_tests.rs::rows_asp_file",),
        }
        for s in ("n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384")
    ],
    *[
        # pqz-pool L3 Task 21 (PQP-0113, PQP-0119): the verifier request's class and `requestId`, each refusal beside its twin
        {
            "file": f"pqz-pool/{s}/typed-signer.json",
            "path": "verifyRefusals",
            "class": "mixed",
            "fields": {"error": vocab(), "accept": vocab(codes=False, accepted=(True,))},
            "one_of": True,
            "readers": readers(
                "tests/pqz_pool_verify_request.rs::verify_request_refusals",
                "test/pqz-pool-signed.test.js::requestId covers every bound field and no authentication field; the refusals",
                *pqz_at(s, "typed_rows"),
            ),
        }
        for s in ("n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384")
    ],
    *[
        # pqz-pool L4 (VS-0007, VS-0032): changes of a request no direct call and no store row is made of; the two builders have no door
        {
            "file": f"pqz-pool/{s}/typed-signer.json",
            "path": "verifyFormRefusals",
            "class": "refusal",
            "fields": {"error": vocab(accepted=ABSENT)},
            "readers": readers(
                "tests/pqz_pool_verify_request.rs::form_refusals",
                "test/pqz-pool-signed.test.js::the direct calls and store rows that are refused",
                *([NONE] * 7),
            ),
        }
        for s in ("n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384")
    ],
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
    {
        # the same check for payment KEM family 2 (pqz-pool L3 Task 7, controller call 6), its rows written by the same
        # forge test
        "file": "ua/payment_request_state_family2.json",
        "path": "rows",
        "class": "mixed",
        "fields": {"outcome": vocab(accepted=("built",))},
        "readers": readers(
            "tests/pqz_pool_published.rs::published_request_verified",
            NONE + " (no published-request check over storage words)",
            *pqz_wrappers("published_request_rows"),
        ),
    },
    {
        # the verdict exchange (VWF-0002): the verifier service's refusals of a request, its code and HTTP status; no signer
        # has the entry point, its readers are the service and the clients' double of it
        "file": "pqz/verdict_wire.json",
        "path": "requestRefusals",
        "class": "refusal",
        "fields": {"error": vocab(), "status": vocab(codes=False, accepted=(400,))},
        "readers": {s: _WIRE_NONE for s in SIGNERS},
        "others": (
            "../scaas-pqz-verifier/src/wire.rs::verdict_wire_file_reads_back",
            "scaas-sdk/tests/verdict_wire.rs::fake_verifier_refuses_a_refusal_rows_body_with_its_code",
        ),
    },
    {
        # step 1 of the lean routes (VWF-0012), as text or in ABI: the service is its one reader
        "file": "pqz/verdict_wire.json",
        "path": "lean.requestRefusals",
        "class": "refusal",
        "fields": {"error": vocab(), "status": vocab(codes=False, accepted=(400,))},
        "readers": {s: _WIRE_NONE for s in SIGNERS},
        "others": ("../scaas-pqz-verifier/src/wire.rs::lean_refusal_rows",),
    },
    {
        # what the service writes, no input refused
        "file": "pqz/verdict_wire.json",
        "path": "errorBodies",
        "class": "not a refusal list",
        "fields": {},
        "readers": {s: _WIRE_NONE for s in SIGNERS},
    },
    {
        # the same of the lean routes (VWF-0012)
        "file": "pqz/verdict_wire.json",
        "path": "lean.errorBodies",
        "class": "not a refusal list",
        "fields": {},
        "readers": {s: _WIRE_NONE for s in SIGNERS},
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


# per file suffix (re-review RR3-2): the line comment, block comments `/* */` (nesting or not; None: none) and the string
# openers, longest first
_C_LIKE = ("//", False, ('"', "'"))
LANGS = {
    ".rs": ("//", True, ('"',)),  # and r"..", r#".."#, char literals (a lifetime is none)
    ".py": ("#", None, ('"""', "'''", '"', "'")),
    ".txt": ("#", None, ('"',)),  # CMakeLists.txt
    ".dart": ("//", True, ('"""', "'''", '"', "'")),
    ".js": ("//", False, ('"', "'", "`")),
    ".qml": ("//", False, ('"', "'", "`")),
    ".go": ("//", False, ('"', "'", "`")),
}
_RS_RAW = re.compile(r'(?<!\w)b?r(#*)"([\s\S]*?)"\1')
_RS_CHAR = re.compile(r"'(?:\\[^'\n]{1,10}|[^'\\\n])'")


def strip(text, lang):
    """`text` without its comments, each string literal replaced by `"<i>"`, and the literals' contents (RFP-0008 point 4;
    re-review RR3-2). Limits, each one a removal at most (fail closed: a reader lost, never one made): escapes are read
    in every string but Rust's raw ones (a Python, Dart or C# raw or verbatim string ending in a backslash runs on); a
    JS template's `${...}` is string; a regex literal, CMake's `#[[ ]]`, C#'s triple-quoted raw strings and code under `#if 0` are not
    known; an unclosed comment or string runs to the end."""
    line, nest, quotes = LANGS.get(lang, _C_LIKE)
    out, strs, i, n = [], [], 0, len(text)
    starts = re.compile(
        "|".join([re.escape(x) for x in (line, "/*", *quotes)] + ([r'(?<!\w)b?r#*"', "'"] * (lang == ".rs")))
    )
    while i < n:
        m = starts.search(text, i)
        out.append(text[i : m.start() if m else n])
        if not m:
            break
        i = m.start()
        q = next((q for q in quotes if text.startswith(q, i)), None)
        raw = _RS_RAW.match(text, i) if lang == ".rs" else None
        if text.startswith(line, i):
            i = n if (j := text.find("\n", i)) < 0 else j
        elif nest is not None and text.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                step = "/*" if nest and text.startswith("/*", i) else "*/" if text.startswith("*/", i) else ""
                depth += {"/*": 1, "*/": -1}.get(step, 0)
                i += len(step) or 1
            out.append(" ")
        elif raw or q:
            if raw:
                body, i = raw.group(2), raw.end()
            else:
                j = i + len(q)
                while j < n and not text.startswith(q, j):
                    j += 2 if text[j] == "\\" else 1
                body, i = text[i + len(q) : j], j + len(q)
            out.append(f'"{len(strs)}"')
            strs.append(body)
        elif lang == ".rs" and (c := _RS_CHAR.match(text, i)):
            out.append("' '")
            i = c.end()
        else:
            out.append(text[i])
            i += 1
    return "".join(out), strs


def defined(name, text, lang):
    """`name` defined in `text`, a file of suffix `lang`, as a test: a function of that name, a test title starting with it,
    or a CMake test list entry (point 4); comments and strings by the language define nothing ([`strip`]; re-review
    RR1-6, RR2-5, RR3-2), nor a line starting as a comment (`//`, `#`, `/*`, `*`)."""
    n = re.escape(name)
    text, strs = strip(text, lang)
    text = "\n".join(x for x in text.splitlines() if not x.lstrip().startswith(("//", "#", "/*", "*")))
    return (
        re.search(rf"\b(def|fn|func|function|void)\s+{n}\s*\(", text) is not None
        or any(strs[int(k)].startswith(name) for k in re.findall(r'\btest\(\s*"(\d+)"', text))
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
        cells = [(s, line["readers"].get(s, "")) for s in SIGNERS]
        # a list whose readers are not signers names them on its line (RFP-0008): paths under clients/
        cells += [(".", cell) for cell in line.get("others", ())]
        for s, cell in cells:
            if cell.startswith(NONE):
                continue
            rel, _, test = cell.partition("::")
            src = clients / s / rel
            if not test or not src.is_file():
                errs.append(f"{where}: {s}: neither a reader test nor {NONE!r}: {cell!r} (point 4)")
            elif not defined(test, src.read_text(), src.suffix):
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
