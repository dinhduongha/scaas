# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 3 (the SDK reads the pool's rows; S6 §6): on one list per file, one outcome replaced by another valid code or one
# row of an unknown shape appended; the SDK's reader goes red on the code or the count.
_T3 = "--lib confidential::pool::rows_tests"
_V = "smartcontracts/vectors"
TASKS["3"] = [
    (
        "request-outcome-other-code",
        [(f"{_V}/zether-pool/delivery.json", '"outcome": "KemHashMismatch"', '"outcome": "AnonRequestForeign"')],
        sdk_test(f"{_T3}::request_and_resend_rows", POOL),
        "kemPk/not-its-hash",
    ),
    (
        "resend-row-appended",
        [(f"{_V}/zether-pool/delivery.json", '"resends": [', '"resends": [\n   {"name": "unknown/shape", "fields": {}, "outcome": "Argument"},')],
        sdk_test(f"{_T3}::request_and_resend_rows", POOL),
        "left: (45, 5)",
    ),
    (
        "malformed-error-other-code",
        [(f"{_V}/zether-pool/derivations.json", '"name": "tier/short",\n      "error": "Argument"', '"name": "tier/short",\n      "error": "PoolProof"')],
        sdk_test(f"{_T3}::view_key_malformed_rows", POOL),
        "tier/short",
    ),
    (
        "view-import-row-appended",
        [(f"{_V}/zether-pool/derivations.json", '"viewKeyImport": [', '"viewKeyImport": [\n    {"name": "unknown/shape", "bytes": "0x"},')],
        sdk_test(f"{_T3}::view_key_import_rows", POOL),
        "left: 17",
    ),
    (
        "typed-digest-other",
        [(f"{_V}/zether-pool/typed.json", '"statementDigest": "0x9c8a6ad29c12c06f38bb13b0f812f918c585497bb78935dde45a6cf6e7da3b89"', '"statementDigest": "0x9e87afa740dea1a111af58f182eff72f296f222bb542108a6006a1b6e24bf009"')],
        sdk_test(f"{_T3}::typed_rows", POOL),
        "depositHidden/delivery statementDigest",
    ),
    (
        "release-sha-other",
        [(f"{_V}/zether-pool/proofs-release.json", '"transcriptSha256": "0x', '"transcriptSha256": "0x0')],
        sdk_test(f"{_T3}::release_rows", POOL),
        "the transcript's sha256",
    ),
]
