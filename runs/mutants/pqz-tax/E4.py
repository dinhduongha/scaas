# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Tasks E4 and E7: the seller's read and comparison, an msig's slots by the checked member call. Run in the namespace of
../../2026-12-22-pqz-tax-mutants.py."""

_SELLER = "clients/scaas-sdk/src/tax/seller.rs"
_MSIG = "clients/scaas-sdk/src/account/msig.rs"


def _tax(test):
    return sdk(f"--test confidential_tax -- --exact {test}")


# the landed call is no source any more, the words are state's (PFS-0012): B3's `the-words-in-force-taken` holds them
TASKS["E4"] = [
    (
        "bound-shown-as-exact",
        [(_SELLER, "w.rate_lo == w.rate_hi && w.floor == 0 && w.cap == 0", "w.floor == 0 && w.cap == 0")],
        _tax("tax_seller_match"),
        "tax_seller_match",
    ),
    (
        "slot-signed-from-a-callers-digest",
        [
            (
                _MSIG,
                "                sign_scaas_member(first, &current, &inner, d, slot, td, expect, own)?\n",
                "                let _ = (own, expect, sign_scaas_member);\n"
                "                let (purpose, digest) = (scaas_purpose(td)?, td.digest()?);\n"
                "                scaas_ua::wallet::msig_slot_sig_current(\n"
                "                    first, &current, &inner, &purpose, &digest, d, None, slot,\n                )?\n",
            )
        ],
        sdk("--lib -- tax_msig_uses_checked_call"),
        "tax_msig_uses_checked_call",
    ),
]
