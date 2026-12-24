# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Tasks PD1 to PD3, ua-rs: the taxed pool payout's build, its confirmation and the payer's reading."""

_P = "clients/ua-rs/src/facade/pqz_pool"


def _t(file, test):
    return (ua(f"--features vectors --test pqz_pool_tax_{file} {test}"), f"{test} ... FAILED")


TASKS["PD1"] = [
    (
        "step-as-salt-taken-for-step-b",
        [(f"{_P}/tax.rs", "let salt = fresh_salt(None)?;", "let salt = after.record.salt;")],
        *_t("build", "pool_tax_salt_source"),
    ),
    (
        "fee-mode-left-to-the-token",
        [(f"{_P}/tax.rs", "        fee_mode(self.pay, fee_b)?;\n", "")],
        *_t("build", "pool_tax_fee_mode"),
    ),
    (
        "step-b-for-another-epochs-auditor",
        [(f"{_P}/tax.rs", "if epoch != after.auditor_epoch {", "if false {")],
        *_t("build", "pool_tax_only_checked_build_proves"),
    ),
    (
        "a-changed-value-confirmed",
        [(f"{_P}/tax.rs", "if c.shown != self.shown || (asks", "if (asks")],
        *_t("confirm", "pool_tax_shown_values_complete"),
    ),
    (
        "step-a-proved-from-other-inputs",
        [
            (
                f"{_P}/withdraw.rs",
                "Stage::Prove(prepared) if prepared != op =>",
                "Stage::Prove(prepared) if prepared.is_null() =>",
            )
        ],
        *_t("confirm", "pool_tax_shown_values_complete"),
    ),
    (
        "a-foreign-blob-read-without-the-comparison",
        [(f"{_P}/tax_read.rs", "Ok(same.then_some(amounts))", "Ok(Some(amounts))")],
        *_t("read", "pool_tax_payer_reads_by_reencryption"),
    ),
]
