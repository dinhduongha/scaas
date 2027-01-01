# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task P14: PQZ payments with a second auditor in `scaas-sdk` (SAU-0070), and the job of a token that takes a proof by its hash
(CTR-PQZ-0082)."""

_SDK14 = "clients/scaas-sdk"
_CONF14 = f"{_SDK14}/src/confidential"
_SUBMIT14 = f"{_SDK14}/src/op/submit.rs"
_CELL14 = "vault,account,wallet,pqz,pqz-set-n2304-kmax4096,admin,user-profile,test-hooks"


def _sdk14(target, name):
    """One test of scaas-sdk on CI's PQZ cell: `target` `--lib` or `--test <file>`."""
    run = f"cargo test --locked -j 1 --features {_CELL14} {target} -- --exact {name}"
    return f"cd {_SDK14} && {CAPPED}{run}"


_debit = _sdk14("--test confidential_pqz", "a_hash_tokens_debit_names_its_proof")
_taxed = _sdk14("--test confidential_tax", "a_tax_payment_on_a_tokens_own_key_is_asked_at_its_request")
_pool = _sdk14("--test confidential_pqz_pool", "an_offchain_step_one_is_accepted_shown_and_asked")
_NAMED = "assertion `left == right` failed: mtx"

TASKS["P14"] = [
    (
        "a-hash-tokens-job-without-the-hash",
        [(_SUBMIT14, "    if p.t.hash_carry {\n", "    if false {\n")],
        _debit,
        _NAMED,
    ),
    (
        "a-proof-tokens-job-with-the-hash",
        [(_SUBMIT14, "    if p.t.hash_carry {\n", "    if true {\n")],
        _debit,
        _NAMED,
    ),
    (
        "the-hash-lost-with-the-verdict",
        [(_SUBMIT14, 'if row.op_json.pointer("/args/proof_hash").is_some() {', "if false {")],
        _debit,
        _NAMED,
    ),
    (
        "the-carry-read-from-another-byte",
        [(f"{_CONF14}/pqz.rs", "    slot0[0] == 1\n", "    slot0[1] == 1\n")],
        _debit,
        _NAMED,
    ),
    (
        "a-debit-that-does-not-say-it",
        [(f"{_CONF14}/pqz_debit.rs", ".hash_carry(hash_carry(&r.slot0))", ".hash_carry(false)")],
        _debit,
        _NAMED,
    ),
    (
        "a-taxed-payment-that-does-not-say-it",
        [
            (
                f"{_CONF14}/pqz_tax.rs",
                "reads.hash_carry(super::pqz::hash_carry(&words.slot0))",
                "reads.hash_carry(false)",
            )
        ],
        _taxed,
        _NAMED,
    ),
    (
        "a-pool-that-does-not-say-it",
        [
            (
                f"{_CONF14}/pqz_pool/pages.rs",
                "hash_carry: crate::confidential::pqz::hash_carry(&slot0)",
                "hash_carry: false",
            )
        ],
        _pool,
        _NAMED,
    ),
]
