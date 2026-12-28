# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Tasks D8 and D9 (the group's end): reading a taxed payment, the rebuild of a past statement."""

_HANDLE = "clients/ua-rs/src/pqz3k/handle/tax.rs"
_BLOB = "clients/ua-rs/src/facade/pqz/tax_blob.rs"
_REBUILD = "clients/ua-rs/src/facade/pqz/tax_rebuild.rs"


def _tax(test):
    return ua(f"--offline --features vectors --test tax_build {test}")


TASKS["D8"] = [
    (
        "reference-failure-skips-the-credit",
        [
            (
                _HANDLE,
                "let digits = read.as_ref().map(|r| r.d);",
                "let digits = read.as_ref().filter(|r| main.as_ref().is_none_or(|b| b.sealed_ref.is_none_or(|s| "
                "b.ref_context(c.record, &self.chain_uid, &c.token).open(&r.seed, s).is_some()))).map(|r| r.d);",
            )
        ],
        _tax("tax_sealedref_failure_same_decisions"),
        "tax_sealedref_failure_same_decisions",
    ),
    (
        "another-auditor-than-the-landings",
        [(_HANDLE, "if a.ua != r.auditor_ua {", "if false {")],
        _tax("tax_reference_after_auditor_replaced"),
        "tax_reference_after_auditor_replaced",
    ),
    (
        "lost-reference-fails-the-recovery",
        [
            (
                _BLOB,
                "reference: self.reopen(&b, &seed),",
                "reference: Some(self.reopen(&b, &seed).ok_or(Error::Argument)?),",
            )
        ],
        _tax("tax_envelope_reopen_key_replaced"),
        "tax_envelope_reopen_key_replaced",
    ),
    (
        "verifier-fee-is-the-whole-fee",
        [
            (
                _REBUILD,
                "            Verification::Offchain { verifier_fee }\n",
                "            Verification::Offchain { verifier_fee: fee }\n",
            )
        ],
        _tax("tax_statement_rebuild_none_after_fee_change"),
        "the verified statement",
    ),
    (
        "mode-not-the-records",
        [
            (
                _REBUILD,
                "match (rec.proof_store, &self.header) {",
                "match (match &self.header { HeaderFrom::Log(_) => 1, HeaderFrom::Call(_, LandedFee::State { .. }) => 2, "
                "_ => 0u8 }, &self.header) {",
            )
        ],
        _tax("tax_rebuild_fee_source"),
        "tax_rebuild_fee_source",
    ),
]
