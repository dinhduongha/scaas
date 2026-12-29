# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 25 (RFP-0004, RFP-0008): the readers this task added. An outcome of each new list replaced by another valid one (the
# vectors file restored byte for byte), one reader dropped from ua-qt's tests while its table line stays.
_V25 = "smartcontracts/vectors"
_ASP25 = f"{_V25}/pqz-pool/n2304-kmax4096/trees.json"
_PUB25 = f"{_V25}/ua/payment_request_state_family2.json"
TASKS["25"] = [
    (
        "asp-refusal-code-replaced",
        [(_ASP25, '"error":"Argument","twin":"list"}\n', '"error":"Aead","twin":"list"}\n')],
        f"{_L23}python3 -m unittest tests.test_vectors.PqzPool.test_asp_rows",
        "label/word-q",
    ),
    (
        "published-outcome-replaced",
        [(_PUB25, '"outcome": "KemHashMismatch"', '"outcome": "Argument"')],
        f"{_L23}python3 -m unittest tests.test_vectors.PqzPool.test_published_request_rows",
        "kemPkHash/A-request/B-record",
    ),
    (
        "uaqt-reader-dropped",
        [("clients/ua-qt/CMakeLists.txt", "pqz_published_request_rows pqz_asp_rows ", "pqz_published_request_rows ")],
        "python3 scripts/vector_refusals.py --check",
        "ua-qt: reader 'pqz_asp_rows' does not occur",
    ),
]
