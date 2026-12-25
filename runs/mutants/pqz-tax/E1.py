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
                "if k.proposed.is_some() || refused || !k.read.holds(&ask) {",
                "if (k.proposed.is_none() && refused) || !k.read.holds(&ask) {",
            )
        ],
        _pay("tax_rebuild_after_change_fresh_salt"),
        "tax_rebuild_after_change_fresh_salt",
    ),
    (
        "silent-rebuild-after-a-refusal",
        [(_PAY, "k.proposed.is_some() || refused ||", "k.proposed.is_some() || (refused && false) ||")],
        _pay("tax_rebuild_after_change_fresh_salt"),
        "tax_rebuild_after_change_fresh_salt",
    ),
    (
        "one-payments-record-serves-another",
        [
            (_PAY, "Record::load(sdk, &r.payment).await?", 'Record::load(sdk, "any").await?'),
            (
                _PAY,
                "let k = Record::new(read, ask.clone());\n            k.keep(sdk, &r.payment).await?;",
                'let k = Record::new(read, ask.clone());\n            k.keep(sdk, "any").await?;',
            ),
        ],
        _read("tax_read_once_per_payment"),
        "tax_read_once_per_payment",
    ),
    (
        "opening-token-built",
        [
            (
                _PAY,
                "if record.read.class() != TokenKeyClass::Registry {",
                "if record.read.class() != TokenKeyClass::Registry && r.payment.is_empty() {",
            )
        ],
        _pay("tax_offchain_token_refused"),
        "tax_offchain_token_refused",
    ),
]
