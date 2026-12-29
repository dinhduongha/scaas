# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 16: the lean rows of `verdict_wire.json` (VWF-0012)."""


def _m(name, path, old, new, test):
    return (name, [(f"{SVC}/src/{path}", old, new)], svc("--lib", test), test)


TASKS["16"] = [
    _m(
        "result-writer-emits-valid-until-as-a-number",
        "lean.rs",
        '"pqzVerifierEpoch": {}, "validUntil": "{}"}}"#,',
        '"pqzVerifierEpoch": {}, "validUntil": {}}}"#,',
        "verdict_wire_file_is_the_generators",
    ),
    _m(
        "abi-row-reencoded-by-the-generator",
        "lean.rs",
        "tuple(&[Part::Dynamic(self.tuple(true))])",
        "tuple(&[Part::Dynamic(self.tuple(false))])",
        "lean_request_rows_decode_to_their_values",
    ),
    _m(
        "refusal-case-skipped",
        "wire.rs",
        '|b, _| set(b, "/extra", json!(1))',
        "|b, _| b.to_string().into_bytes()",
        "verdict_wire_file_is_the_generators",
    ),
]
