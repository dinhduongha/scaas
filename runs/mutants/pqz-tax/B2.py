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
]
