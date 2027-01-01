# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Tasks E1 and E2: the build read, the record kept with a payment, the payment call. Run in the namespace of
../../2026-12-22-pqz-tax-mutants.py."""

_READ = "clients/scaas-sdk/src/confidential/tax_read.rs"
_SHARED = "clients/scaas-sdk/src/confidential/tax_shared.rs"
_PAY = "clients/scaas-sdk/src/confidential/pqz_tax.rs"


def _read(test):
    return sdk(f"--test confidential_tax_read -- --exact {test}")


def _pay(test):
    return sdk(f"--test confidential_tax -- --exact {test}")


TASKS["E1"] = [
    (
        "one-discovered-node-serves",
        [(_SHARED, ".read_at_block(block, Purpose::FeedsDecryption, f)", ".read_at_block(block, Purpose::Plain, f)")],
        _read("tax_key_reads_discovered_node"),
        "tax_key_reads_discovered_node",
    ),
    (
        "built-before-the-confirmation",
        [
            (
                _PAY,
                "if k.proposed.is_some() || refused(since) || !k.read.holds(ask) {",
                "if (k.proposed.is_none() && refused(since)) || !k.read.holds(ask) {",
            )
        ],
        _pay("tax_rebuild_after_change_fresh_salt"),
        "tax_rebuild_after_change_fresh_salt",
    ),
    (
        "silent-rebuild-after-a-refusal",
        [(_PAY, "if k.proposed.is_some() || refused(since) || !k.read.holds(ask) {", "if k.proposed.is_some() || (refused(since) && false) || !k.read.holds(ask) {")],
        _pay("tax_rebuild_after_change_fresh_salt"),
        "tax_rebuild_after_change_fresh_salt",
    ),
    (
        "one-payments-record-serves-another",
        [
            (_PAY, "Slot::load(sdk, (&key.seed, ua), &r.payment, &payee).await?", 'Slot::load(sdk, (&key.seed, ua), "any", &payee).await?'),
        ],
        _read("tax_read_once_per_payment"),
        "tax_read_once_per_payment",
    ),
    (
        # an opening token's payment is built since 2026-12-30: this one builds it as a plain token's
        "opening-token-built-as-a-plain-one",
        [
            (
                _PAY,
                "let opening = record.read.class().opening();",
                "let opening = record.read.class().opening() && r.payment.is_empty();",
            )
        ],
        _pay("a_tax_payment_on_an_opening_token_seals_to_its_readers"),
        "a_tax_payment_on_an_opening_token_seals_to_its_readers",
    ),
]
