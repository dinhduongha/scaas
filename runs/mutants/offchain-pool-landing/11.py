# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 11: the taxed payment from the pool on an `OFFCHAIN` token (PPX-0060, PPX-0063, VS-0003)."""

_ASKED = "an_offchain_taxed_payment_is_asked_by_its_party"
_REBUILT = "pool_tax_verify_request_is_rebuilt_and_signed"
_ID = "swapped_psid_pair_refused_by_the_expected_verdict"
_UA_RS = "clients/ua-rs"


def _ua(test):
    """One test of ua-rs' taxed build."""
    return (
        "CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_DEV_CODEGEN_UNITS=256 scripts/capped cargo test --locked -j1"
        f" --manifest-path {_UA_RS}/Cargo.toml --features vectors --test pqz_pool_tax_build -- {test}"
    )


TASKS["11"] = [
    (
        "tax-payout-under-the-pool-id",
        [
            (
                f"{POOL}/verifier.rs",
                '            "mtxPoolPayWithTax" => self.pool_tax_psid,\n',
                '            "mtxPoolPayWithTax" => Some(self.pool_psid),\n',
            )
        ],
        sdk(_ID),
        "mtxPoolPayWithTax",
    ),
    (
        "tax-debit-under-the-pools-tax-id",
        [
            (
                f"{POOL}/verifier.rs",
                '            "mtxConfidentialPayWithTax" => self.tax_psid,\n',
                '            "mtxConfidentialPayWithTax" => self.pool_tax_psid,\n',
            )
        ],
        sdk(_ID),
        "mtxConfidentialPayWithTax",
    ),
    (
        "pool-proof-under-the-value-id",
        [
            (
                f"{POOL}/verifier.rs",
                "            e if POOL_PROOFS.contains(&e) => Some(self.pool_psid),\n",
                "            e if POOL_PROOFS.contains(&e) => Some(self.psid),\n",
            )
        ],
        sdk(_ID),
        "mtxPoolDepositComplete",
    ),
    (
        "value-proof-under-the-pool-id",
        [
            (
                f"{POOL}/verifier.rs",
                "            _ => Some(self.psid),\n",
                "            _ => Some(self.pool_psid),\n",
            )
        ],
        sdk(_ID),
        "mtxConfidentialTransferSingle",
    ),
    (
        "tax-fit-without-the-verdict",
        [
            (
                f"{POOL}/tax_pay.rs",
                "        let t = tables(c, &l.precompiled, fit.verdict(c)?, modes.second);\n        let fits",
                "        let t = tables(c, &l.precompiled, (0, 0), modes.second);\n        let fits",
            )
        ],
        sdk("the_taxed_fit_counts_the_verdict"),
        "the_taxed_fit_counts_the_verdict",
    ),
    (
        "tax-asked-by-the-payer",
        [
            (
                f"{POOL}/tax_pay.rs",
                "party(own, &b.step.by.relayer, &b.payee, &b.scan)?",
                "party(own, &b.step.by.relayer, &word32(&b.scan.ua)?, &b.scan)?",
            )
        ],
        sdk(_ASKED),
        _ASKED,
    ),
    (
        "tax-openings-hash-not-recomputed",
        [
            (
                f"{_UA_RS}/src/facade/pqz_pool/tax.rs",
                '    if hash != atom::<32>("bytes32", op, "openingsHash")? {\n',
                "    if hash.is_empty() {\n",
            )
        ],
        _ua(_REBUILT),
        "opening",
    ),
    (
        "tax-reader-at-another-version",
        [
            (
                f"{_UA_RS}/src/facade/pqz_pool/tax.rs",
                "Some(k) if (k.ua, k.record.version) == (ua, version) =>",
                "Some(k) if k.ua == ua =>",
            )
        ],
        _ua(_REBUILT),
        "opening",
    ),
    (
        "tax-recipient-taken-from-the-caller",
        [
            (
                f"{_UA_RS}/src/facade/pqz_pool/verdict.rs",
                'landed(recipient)?);\n                let of = (b, arg("out")?);\n',
                'landed(recipient).map(|_| to.payee.ua)?);\n                let of = (b, arg("out")?);\n',
            )
        ],
        _ua(_REBUILT),
        "another recipient",
    ),
]
