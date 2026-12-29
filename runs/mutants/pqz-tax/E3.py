# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Tasks E3, E5 and E6: the invoice's rules, the fit, the configuration's warning. Run in the namespace of
../../2026-12-22-pqz-tax-mutants.py."""

_INVOICE = "clients/scaas-sdk/src/tax/invoice.rs"
_FIT = "clients/scaas-sdk/src/tax/fit.rs"
_ADMIN = "clients/scaas-sdk/src/admin.rs"


def _invoice(test):
    return sdk(f"--test confidential_tax_invoice -- --exact {test}")


TASKS["E3"] = [
    (
        "failed-signature-shown-as-unsigned",
        [
            (
                _INVOICE,
                "q.verify(s.kind, &key, &sig)\n                .map_err(|_| SdkError::QrSignatureInvalid)?;",
                "if q.verify(s.kind, &key, &sig).is_err() {\n                let invoice = self.invoice.clone();\n"
                "                return Ok(CheckedInvoice { invoice, signed: false });\n            }",
            )
        ],
        sdk("--test confidential_tax -- --exact taxpay_invoice_checked_by_review"),
        "taxpay_invoice_checked_by_review",
    ),
    (
        "price-of-a-stated-tax-edited",
        [
            (
                _INVOICE,
                "matches!(stated, StatedTax::Amount { .. }) && Some(p) != r.price",
                "matches!(stated, StatedTax::Amount { .. }) && r.price.is_none() && p.is_zero()",
            )
        ],
        _invoice("tax_invoice_price"),
        "tax_invoice_price",
    ),
    (
        "invoice-value-rounded-down",
        [(_INVOICE, "if scale.is_zero() || !(x % scale).is_zero() {", "if scale.is_zero() {")],
        _invoice("tax_invoice_scale"),
        "tax_invoice_scale",
    ),
    (
        "regular-gas-alone",
        [
            (
                _FIT,
                "cap.is_none_or(|c| regular <= c) && total <= block",
                "cap.is_none_or(|c| regular <= c) && regular.min(total) <= block",
            )
        ],
        sdk("--lib -- tax_fit_two_limits"),
        "tax_fit_two_limits",
    ),
    (
        "least-amount-warning-missing",
        [
            (
                _ADMIN,
                "Ok(terms::collapses(&classes, min, max.saturating_to()))",
                "Ok(terms::collapses(&classes, min, max.saturating_to()) && min == 0)",
            )
        ],
        sdk("--lib -- tax_min_amt_collapse_warns"),
        "tax_min_amt_collapse_warns",
    ),
]
