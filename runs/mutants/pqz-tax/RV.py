# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The fixes of the pre-merge review of pqz-opening-debits (rows C-1, C-2, M-3, OD-3, OD-4)."""

_TAX = "clients/ua-rs/src/pqz3k/handle/tax.rs"


def _rv(target, test):
    return ua(f"--offline --features vectors --test {target} {test}")


TASKS["RV"] = [
    (
        "auditors-version-not-compared",
        [(_TAX, "if version != of {", "if version != of && false {")],
        _rv("tax_build", "tax_credit_not_checked_is_no_skip"),
        "the auditor's rotated key",
    ),
    (
        "groups-credit-on-any-read",
        [
            (
                _TAX,
                "if self.group && c.record.auditor_on && !(c.reads.finalized && c.reads.strict_majority) {",
                "if false {",
            )
        ],
        _rv("tax_build", "tax_credit_not_checked_is_no_skip"),
        "tax_credit_not_checked_is_no_skip",
    ),
    (
        "a-container-never-kept-taken-for-a-share",
        [
            (
                "clients/ua-rs/src/wallet/pqz_group.rs",
                "RecipientId::Ua { ua, version } if kept && ua == self.own_ua(key)? => {",
                "RecipientId::Ua { ua, version } if (kept || true) && ua == self.own_ua(key)? => {",
            )
        ],
        _rv("pqz3k", "reseal_refuses_unauthenticated_rebuilder"),
        "not kept here",
    ),
    (
        "a-migrations-remainder-left-behind",
        [
            (
                "clients/ua-rs/src/pqz3k/handle/debit.rs",
                "if self.group && to.ua() == self.ua && rest != 0 {",
                "if self.group && to.ua() == self.ua && rest != 0 && false {",
            )
        ],
        _rv("pqz3k", "migration_is_flagged_to_its_cosigners"),
        "migration_is_flagged_to_its_cosigners",
    ),
    (
        "other-amounts-than-the-invoices",
        [
            (
                "clients/ua-rs/src/facade/pqz/tax_build.rs",
                "if (u128::from(net), u128::from(tax)) != (pay.net, pay.tax))",
                "if (u128::from(net), u128::from(tax)) != (pay.net, pay.tax) && false)",
            )
        ],
        _rv("tax_build", "a_payment_is_refused_before_the_key"),
        "other amounts than the invoice's",
    ),
]
