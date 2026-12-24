# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task B2: the taxed payment in scaas-pqz-verifier: its keys, its id, a leg's owner by the record."""

_VS = "scaas-pqz-verifier/src/lib.rs"


def vs(name):
    return (
        "cd scaas-pqz-verifier && CARGO_INCREMENTAL=0 ../scripts/capped cargo test --offline --locked -j2 --test service"
        f" {name}"
    )


TASKS["B2"] = [
    (
        "the-key-list-of-op-1",
        [(_VS, "for ua in [a.payee, a.taxAccount, a.feePayee] {", "for ua in [a.payee] {")],
        vs("tax_keys_all_checked"),
        "tax_keys_all_checked",
    ),
    (
        "the-verdict-under-the-ordinary-id",
        [(_VS, "        Ok((psid, want))", "        Ok((stmt::PQZL_ID.into(), want))")],
        vs("tax_verdict_id"),
        "tax_verdict_id",
    ),
    (
        "a-taxed-blob-to-the-built-lookup",
        [(_VS, "            1 => Ok(Some(r)),", "            1 => Ok(None),")],
        vs("tax_disclose_owner_by_record"),
        "tax_disclose_owner_by_record",
    ),
    (
        "leg-2-without-reading-the-fee-leg",
        [(_VS, "let legs = if r.feeLeg { 3 } else { 2 };", "let legs = 3;")],
        vs("tax_leg_owner_lookup_refuses"),
        "tax_leg_owner_lookup_refuses",
    ),
    (
        "kind-2-from-auditor-ua-of",
        [
            (
                _VS,
                "        if d.kind == 2 {\n            return if r.auditorOn {",
                (
                    "        if d.kind == 2 {\n"
                    "            let entryRef = d.entry_ref;\n"
                    "            let c = IPqzToken::auditorUAOfCall { entryRef };\n"
                    "            return self.read(at, t.at, c).await;\n"
                    "        }\n"
                    "        if d.kind == 2 {\n            return if r.auditorOn {"
                ),
            )
        ],
        vs("tax_leg_owner_lookup_refuses"),
        "tax_leg_owner_lookup_refuses",
    ),
    (
        "max-depth-raised",
        [(_VS, "pub const MAX_DEPTH: usize = 4;", "pub const MAX_DEPTH: usize = 5;")],
        vs("tax_request_shape_http"),
        "tax_request_shape_http",
    ),
    (
        "the-id-before-the-length",
        [(_VS, "        if !known {", "        if !known && ids.iter().any(|id| st[32..64] == *id) {")],
        vs("tax_verdict_id"),
        "tax_verdict_id",
    ),
    (
        "leg-2-in-the-main-blob",
        [(_VS, "let (blob, end) = if j == 2 {", "let (blob, end) = if j == 3 {")],
        vs("tax_disclose_owner_by_record"),
        "tax_disclose_owner_by_record",
    ),
    (
        "the-view-with-binding-0",
        [(_VS, "abi::tax_statement_call(t, binding)", "abi::tax_statement_call(t, B256::ZERO)")],
        vs("tax_verdict_id"),
        "tax_verdict_id",
    ),
]
