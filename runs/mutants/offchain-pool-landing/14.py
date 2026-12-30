# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 14: VS-0062's row in the review of a prepared operation, before the verifier is asked (PQP-0114, VS-0062)."""

_L = f"{POOL}/learns.rs"
_ROW = "the_row_is_shown_before_the_verifier_is_asked"

TASKS["14"] = [
    (
        "verdict-asked-before-the-review",
        [
            (
                f"{SDK}/src/op/quote.rs",
                "                let offline = prepared.t.quote.as_ref();\n",
                "                let offline = prepared.t.quote.as_ref();\n"
                "                if let Some(r) = &prepared.t.verdict {\n"
                '                    let v = serde_json::json!({"request": r, "extra": prepared.t.extra});\n'
                "                    let m = &prepared.t.message;\n"
                "                    use crate::confidential::pqz_pool::ask::Ask;\n"
                "                    if let Ok(mut a) = Ask::open(&sdk, &prepared.chain(), m, &v).await {\n"
                "                        let _ = a.round(&sdk).await;\n"
                "                    }\n"
                "                }\n",
            )
        ],
        sdk(_ROW),
        "asked before the review",
    ),
    (
        "review-row-of-another-operation",
        [
            (
                _L,
                "    let (_, asks, hidden) = class(entry, message, request)?;\n",
                '    let (_, asks, hidden) = class("mtxPoolLink", message, request)?;\n    let _ = entry;\n',
            )
        ],
        sdk(_ROW),
        "mtxPoolDepositHidden",
    ),
    (
        "request-field-missing-from-the-row",
        [(_L, '    "linkCommit",\n    "linkHash",\n    "minAmt",\n', '    "linkCommit",\n    "minAmt",\n')],
        sdk("every_field_of_a_request_has_a_place"),
        "without its one place",
    ),
    (
        "hidden-without-its-condition",
        [
            (
                _L,
                "    if !sealed {\n        super::door::set(&mut out,",
                "    if false && !sealed {\n        super::door::set(&mut out,",
            )
        ],
        sdk("the_row_is_of_the_request"),
        "holder-key-not-recovered",
    ),
]
