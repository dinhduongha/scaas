# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Tasks E4 and E7: the seller's read and comparison, an msig's slots by the checked member call. Run in the namespace of
../../2026-12-22-pqz-tax-mutants.py."""

_SELLER = "clients/scaas-sdk/src/tax/seller.rs"
_LANDED = "clients/scaas-sdk/src/confidential/tax_seller.rs"
_MSIG = "clients/scaas-sdk/src/account/msig.rs"


def _tax(test):
    return sdk(f"--test confidential_tax -- --exact {test}")


TASKS["E4"] = [
    (
        "bound-shown-as-exact",
        [(_SELLER, "w.rate_lo == w.rate_hi && w.floor == 0 && w.cap == 0", "w.floor == 0 && w.cap == 0")],
        _tax("tax_seller_match"),
        "tax_seller_match",
    ),
    (
        "unread-terms-match",
        [
            (
                _SELLER,
                "(None, _) => differences.push(TaxDifference::TermsNotRead),",
                "(None, _) => {}",
            )
        ],
        _tax("tax_seller_match"),
        "tax_seller_match",
    ),
    (
        "another-payments-call-read",
        [(_LANDED, "made.then_some((class, words))", "(made || !made).then_some((class, words))")],
        _tax("tax_received_reads_the_landed_call"),
        "tax_received_reads_the_landed_call",
    ),
    (
        "another-contracts-call-read",
        [(_LANDED, ".filter(|t| t.to == Some(token))", ".filter(|t| t.to.is_some())")],
        _tax("tax_received_reads_the_landed_call"),
        "tax_received_reads_the_landed_call",
    ),
    (
        "slot-signed-from-a-callers-digest",
        [
            (
                _MSIG,
                "        sign_scaas_member(\n            first,\n            &current,\n            &inner,\n            d,\n"
                "            slot,\n            asked.td,\n            asked.expect,\n            own,\n        )\n",
                "        let _ = (own, sign_scaas_member);\n"
                "        let (purpose, digest) = (scaas_purpose(asked.td)?, asked.td.digest()?);\n"
                "        scaas_ua::wallet::msig_slot_sig_current(\n"
                "            first, &current, &inner, &purpose, &digest, d, None, slot,\n        )\n",
            )
        ],
        sdk("--lib -- tax_msig_uses_checked_call"),
        "tax_msig_uses_checked_call",
    ),
]
