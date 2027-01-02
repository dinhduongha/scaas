# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task B2: the taxed payment in scaas-pqz-verifier: its keys, its id, a leg's owner by the record."""

_VS = "scaas-pqz-verifier/src/lib.rs"
_VH = "scaas-pqz-verifier/src/http.rs"
_VA = "scaas-pqz-verifier/src/abi.rs"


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
        [(_VS, "        Ok((psid, want))\n    }\n\n    /// The token's `secondAuditorPsid()`", "        Ok((stmt::PQZL_ID.into(), want))\n    }\n\n    /// The token's `secondAuditorPsid()`")],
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
        [(_VS, "let (blob, end) = if j == 2 && !r.feeShared {", "let (blob, end) = if j == 3 && !r.feeShared {")],
        vs("tax_disclose_owner_by_record"),
        "tax_disclose_owner_by_record",
    ),
    (
        "the-view-with-binding-0",
        [(_VS, "n.check, binding)", "n.check, B256::ZERO)")],
        vs("tax_verdict_id"),
        "tax_verdict_id",
    ),
    # the pre-merge review of B2 (2026-12-24)
    (
        "a-revert-to-the-built-lookup",
        [
            (
                _VS,
                "        let r = self.read(at, t.at, c).await?.record;\n",
                "        let Ok(r) = self.read(at, t.at, c).await else {\n            return Ok(None);\n        };\n        let r = r.record;\n",
            )
        ],
        vs("tax_leg_owner_lookup_refuses"),
        "tax_leg_owner_lookup_refuses",
    ),
    (
        "part-2-as-a-main-blob",
        [(_VS, "            1 => Ok(Some(r)),", "            1 | 2 => Ok(Some(r)),")],
        vs("tax_leg_owner_lookup_refuses"),
        "tax_leg_owner_lookup_refuses",
    ),
    (
        "leg-2-always-with-the-auditor-copy",
        [
            (
                _VS,
                "(code.get(1..).unwrap_or_default().to_vec(), pkp + leg)",
                "(code.get(1..).unwrap_or_default().to_vec(), pkp + 2 * vp + 32)",
            )
        ],
        vs("tax_disclose_owner_by_record"),
        "tax_disclose_owner_by_record",
    ),
    (
        "a-key-without-its-stored-proof",
        [(_VS, "        if pop.is_empty() {", "        if false {")],
        vs("tax_keys_all_checked"),
        "tax_keys_all_checked",
    ),
    (
        "two-arguments-of-one-type-swapped",
        [(_VA, "        vNet: Bytes,\n        vTax: Bytes,", "        vTax: Bytes,\n        vNet: Bytes,")],
        vs("views_are_the_contracts"),
        "views_are_the_contracts",
    ),
    (
        "two-record-flags-swapped",
        [(_VA, "        bool auditorOn;\n        bool feeLeg;", "        bool feeLeg;\n        bool auditorOn;")],
        vs("views_are_the_contracts"),
        "views_are_the_contracts",
    ),
    (
        "the-record-read-outside-the-agreement",
        [
            (
                _VS,
                "        let r = self.read(at, t.at, c).await?.record;\n",
                '        let out = self.chain.call(at.node, at.block, t.at, c.abi_encode().into()).await;\n        let out = out.map_err(|e| chain_refusal("taxedEntry", e))?;\n        let r = IPqzTaxedPayment::taxedEntryCall::abi_decode_returns(&out);\n        let r = r.map_err(|_| refuse("CHAIN_READ_FAILED", ""))?.record;\n',
            )
        ],
        vs("no_chain_read_after_the_proof_check_under_strict_majority"),
        "every read before the first proof",
    ),
    (
        "a-struct-as-an-array",
        [(_VH, "Value::Array(_) | Value::Null => false,", "Value::Null => false,")],
        vs("tax_request_shape_http"),
        "tax_request_shape_http",
    ),
    (
        "a-null-as-an-absent-field",
        [(_VH, "Value::Array(_) | Value::Null => false,", "Value::Array(_) => false,")],
        vs("tax_request_shape_http"),
        "tax_request_shape_http",
    ),
]
