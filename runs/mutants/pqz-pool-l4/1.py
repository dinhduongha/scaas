# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 1 and the fixture's generator (VWF-0004, VWF-0006 to VWF-0008; the S5 spec's §8).
_V = "clients/scaas-sdk/src/confidential/verdict.rs"
_D = "clients/scaas-sdk/src/confidential/pqz_debit.rs"
_F = "clients/scaas-sdk/tests/common/fake_verifier.rs"
_W = "smartcontracts/vectors/pqz/verdict_wire.json"
_L = "scaas-pqz-verifier/src/lib.rs"
TASKS["1"] = [
    (
        "sdk-sends-p-as-string",
        [
            (
                _D,
                "        op: pqz_verdict_op(&op)?,\n",
                "        op: {\n            let mut o = pqz_verdict_op(&op)?;\n"
                '            o["args"]["p"] = json!(o["args"]["p"].to_string());\n            o\n        },\n',
            )
        ],
        sdk_test("--lib sdk_request_equals_a_request_row"),
        "sdk_request_equals_a_request_row",
    ),
    (
        "reader-chainid-number-only",
        [(_V, "Some(h) => u64::from_str_radix(h, 16).ok(),", "Some(_) => None,")],
        sdk_test("--lib answer_rows_read_to_their_values"),
        "answer_rows_read_to_their_values",
    ),
    (
        "fake-accepts-any-body",
        [(_F, "(!of.iter().any(|r| same_form(body, &r[\"body\"])))", "(of.is_empty())")],
        sdk_test("--test verdict_wire fake_verifier_refuses_a_refusal_rows_body_with_its_code"),
        "with another token accepted",
    ),
    (
        "one-request-row-more",
        # a row more or less, the file's own `counts` left as it was
        [(_W, '  "requests": [\n    {', '  "requests": [\n    {"route": ""},\n    {')],
        rpc_test("--test verdict_wire section_counts_asserted"),
        "section_counts_asserted",
    ),
    (
        "service-takes-an-unknown-op-field",
        [(_L, "#[serde(deny_unknown_fields)]\npub struct Op {", "pub struct Op {")],
        "cd scaas-pqz-verifier && ../scripts/capped cargo test --locked --lib verdict_wire_file_is_the_generators",
        "unknown-field-in-op",
    ),
]
