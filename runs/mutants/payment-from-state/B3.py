# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task B3 with B4's readers (PFS-0011, 0012, 0015, 0016, 0017): the words and the fee of a landing, from state. "Calldata read when
it is served" has no line to change: no reader asks for a transaction any more."""

TERMS = "clients/scaas-sdk/src/tax/terms.rs"
REBUILD = "clients/ua-rs/src/facade/pqz/tax_rebuild.rs"
PROVEN = "clients/ua-rs/src/facade/pqz/proven.rs"
RECORD = "clients/ua-rs/src/facade/pqz_path.rs"
ZSTATE = "clients/zether-prover/src/state.rs"
ZETHER_SDK = "vault,account,wallet,zether,zether-anon"
PQZ_SDK = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,test-hooks"
FEES = "offchain_none_tries_the_fee_rows"
ONE = "received_credit_refuses_one_change"
CREDITS = "ztax_receivers_credits"
NO_ROW = "tax_received_reads_the_landing_from_state"
MODE = "call_names_its_verification"
LOGGED = "tax_statement_from_log_after_terms_changed"

TASKS["B3"] = [
    (
        "the-words-in-force-taken",
        [
            (
                TERMS,
                "    let c = confTaxClassAtCall {\n        taxClass: class,\n        version: terms,\n    };\n",
                "    let c = confTaxClassAtCall {\n        taxClass: class,\n        version: terms + 1,\n    };\n",
            )
        ],
        sdk(ZETHER_SDK, CREDITS),
        CREDITS,
    ),
    (
        "a-logged-word-not-held-to-the-landings",
        [
            (
                REBUILD,
                "x == block && fee_word",
                "(x.payee, x.tax_account, x.fee_payee, x.pay_id, x.env_hash)\n                    "
                "== (b.payee, b.tax_account, fee_payee, b.pay_id, env_hash)\n                    && fee_word",
            )
        ],
        ua("--test tax_build", LOGGED),
        LOGGED,
    ),
    (
        "the-floors-row-read-without-a-fee-leg",
        [(TERMS, "    if floors != 0 {\n", "    if floors != u16::MAX {\n")],
        cargo("scaas-sdk", PQZ_SDK, "--test confidential_tax", NO_ROW),
        NO_ROW,
    ),
    (
        "the-least-amounts-row-read-at-version-0",
        [(TERMS, "    if min_amt != 0 {\n", "    if min_amt != u16::MAX {\n")],
        cargo("scaas-sdk", PQZ_SDK, "--test confidential_tax", NO_ROW),
        NO_ROW,
    ),
    (
        "a-version-of-the-floors-without-a-leg",
        [(ZSTATE, " || (!t.fee_leg && e.versions[2] != 0) {\n", " {\n")],
        zp("state", ONE),
        "the floors' version",
    ),
    (
        "the-parser-at-the-old-limit",
        [(ZSTATE, "        || flags > 31\n", "        || flags > 15\n")],
        zp("state", ONE),
        ONE,
    ),
    (
        "every-flag-bit-accepted",
        [(ZSTATE, "        || flags > 31\n", "")],
        zp("state", ONE),
        "a flag above",
    ),
    (
        "proof-store-2-admitted",
        [(RECORD, "        || proof_store > 1\n", "        || proof_store > 2\n")],
        ua("--lib", "facade::pqz_path"),
        "proofStore 2",
    ),
    (
        "the-first-fee-given-taken",
        [
            (
                PROVEN,
                "            if crate::keccak256(stmt) == self.hash {\n                return Ok(());\n            }\n",
                "            return Ok(());\n",
            )
        ],
        ua("--test facade_pqz_proof", FEES),
        FEES,
    ),
    (
        "the-fee-0-never-tried",
        [
            (
                PROVEN,
                "                .iter()\n                .map(|f| Verification::Offchain { verifier_fee: *f })\n",
                "                .iter()\n                .filter(|f| **f != 0)\n                .map(|f| Verification::Offchain { verifier_fee: *f })\n",
            )
        ],
        ua("--test facade_pqz_proof", FEES),
        FEES,
    ),
    (
        "a-try-on-a-precompile-token",
        [
            (
                PROVEN,
                '            (Some("PRECOMPILE"), [false, false]) => Ok(CallFee::Precompile),\n',
                '            (Some("PRECOMPILE"), _) => Ok(CallFee::Precompile),\n',
            )
        ],
        ua("--lib", MODE),
        MODE,
    ),
    (
        "an-offchain-call-without-its-fees-and-hash",
        [
            (
                PROVEN,
                '            (Some("PRECOMPILE"), [false, false]) => Ok(CallFee::Precompile),\n',
                "            (_, [false, false]) => Ok(CallFee::Precompile),\n",
            )
        ],
        ua("--lib", MODE),
        MODE,
    ),
    (
        "a-class-read-one-word-off",
        [
            (
                "clients/scaas-sdk/src/tax/terms/abi.rs",
                "uint64 eta; uint64 retiresAt; uint16 version; }",
                "uint64 eta; uint16 version; uint64 retiresAt; }",
            )
        ],
        sdk(ZETHER_SDK, "tax::terms::"),
        "two_classes_at_their_own_versions",
    ),
    (
        "the-numbers-of-a-landing-refused",
        [("clients/ua-rs/src/facade/pqz.rs", "    only_low(ptr, 29)?;\n", "    only_low(ptr, 20)?;\n")],
        ua("--test tax_build", "taxed_entry_commands_are_not_built"),
        "FAILED",
    ),
]
