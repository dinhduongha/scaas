# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# F5, V-5 / X-2: a taxed payment's proof system id by entry, its renewal, the request row of op 17 (PPX-0063, PQP-0101).
_V = "clients/scaas-sdk/src/confidential/pqz_pool/verifier.rs"
_BY_CLASS = "--lib renewal_by_class"
_READ = "--lib verifier_read_and_verdict_asked_of_the_chain"

TASKS["F5"] = [
    (
        "taxed-pool-payment-under-the-pools-id",
        [(_V, '"mtxPoolPayWithTax" => self.pool_tax_psid,', '"mtxPoolPayWithTax" => Some(self.pool_psid),')],
        sdk_test(_BY_CLASS),
        "renewal_by_class",
    ),
    (
        "taxed-payment-under-the-pools-tax-id",
        [(_V, '"mtxConfidentialPayWithTax" => self.tax_psid,', '"mtxConfidentialPayWithTax" => self.pool_tax_psid,')],
        sdk_test(_BY_CLASS),
        "renewal_by_class",
    ),
    (
        "taxed-entry-renewed-without-its-id",
        [(_V, "    side.psid_of(entry).ok_or(SdkError::Argument)?;\n    class(entry)", "    let _ = side.psid_of(entry);\n    class(entry)")],
        sdk_test(_BY_CLASS),
        "by the other id",
    ),
    (
        "taxed-pool-payment-renewed-by-its-pqz-auth",
        [
            (_V, '        | "mtxPoolPayWithTax"\n        | "mtxPoolLink" =>', '        | "mtxPoolLink" =>'),
            (_V, '        | "mtxConfidentialPayWithTax"\n        | "mtxUnshield"', '        | "mtxConfidentialPayWithTax"\n        | "mtxPoolPayWithTax"\n        | "mtxUnshield"'),
        ],
        sdk_test(_BY_CLASS),
        "renewal_by_class",
    ),
    (
        "zero-id-held",
        [(_V, "W::try_from(w).ok().filter(|w| *w != [0; 32])", "W::try_from(w).ok()")],
        sdk_test(_READ),
        "0: a token without a pool",
    ),
    (
        "tax-ids-swapped-at-the-read",
        [(_V, 'let tax_psid = tax("proofSystemIdTax()")', 'let tax_psid = tax("poolTaxPsid()")')],
        sdk_test(_READ),
        "0: a token without a pool",
    ),
    (
        "auditor-word-without-a-list",
        [("clients/scaas-sdk/src/confidential/pqz_tax.rs", "audited && super::pqz::auditor_list(&words.slot0)", "audited")],
        sdk_test("--test confidential_tax tax_fit_before_the_proof"),
        "tax_fit_before_the_proof",
    ),
]
