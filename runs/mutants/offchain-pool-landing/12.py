# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 12: every debit and read of a holder on a token of its own key without the opening (PQP-0142, PQP-0143 point 7)."""

_C = f"{SDK}/src/confidential"
_WORD = "a_tokens_own_key_is_used_under_the_holders_word"
_TAX = "a_tax_payment_on_a_tokens_own_key_is_asked_at_its_request"
_READ = "a_holders_read_never_accepts_an_exposed_key_by_itself"
_KEY = "a_token_key_reads_under_the_holders_word"
_PQZ = "--test confidential_pqz"

TASKS["12"] = [
    (
        "registry-key-on-a-scoped-token",
        [
            (
                f"{_C}/pqz_key.rs",
                "            (1, false) => Of::Registry(",
                "            (1 | 3, false) => Of::Registry(",
            )
        ],
        sdk(_WORD, _PQZ),
        "LegKeyMismatch",
    ),
    (
        "scope-of-another-token",
        [
            (
                f"{_C}/pqz_key.rs",
                "        let of = (&self.chain_uid, &self.token);\n",
                "        let of = (&self.chain_uid, &[0x5a; 20]);\n",
            )
        ],
        sdk(_WORD, _PQZ),
        "LegKeyMismatch",
    ),
    (
        "acceptance-defaulted",
        [
            (
                f"{_C}/pqz_key.rs",
                "        let accept = accepted(&space, (&chain_uid, &token), accept)?;\n",
                "        let given = Some(AcceptTokenKeyExposure { chain_uid, token });\n"
                "        let accept = accepted(&space, (&chain_uid, &token), accept).unwrap_or(given);\n",
            )
        ],
        sdk(_WORD, _PQZ),
        "TokenKeyExposureNotAccepted",
    ),
    (
        "acceptance-not-in-the-review",
        [(f"{_C}/pqz_debit.rs", "                d.review.extend(opens.shown());\n", "")],
        sdk(_WORD, _PQZ),
        _WORD,
    ),
    (
        "taxed-check-asked-before-the-forms-row",
        [
            (
                f"{SDK}/src/op/prepared.rs",
                "        if sum.is_none() {\n            return self.quoted_over(None);\n        }\n",
                "",
            )
        ],
        sdk("a_tax_payment_without_its_forms_row_goes_by_the_gateways", "--test confidential_tax"),
        "GasUnquoted",
    ),
    (
        "acceptance-not-in-the-taxed-review",
        [(f"{_C}/pqz_tax.rs", "    warnings.extend(opens.shown());\n", "")],
        sdk(_TAX, "--test confidential_tax"),
        "exposure.tokenKey",
    ),
    (
        "taxed-payment-asked-at-its-send",
        [(f"{POOL}/ask.rs", '    "mtxConfidentialPayWithTax",\n', '    "mtxUnshield",\n')],
        sdk(_TAX, "--test confidential_tax"),
        "at-request",
    ),
    (
        "decrypting-read-on-one-discovered-node",
        [
            (
                f"{_C}/pqz.rs",
                "        .read_at_block(final_block(&chain_profile), PURPOSE, |at| async move {\n"
                '            word(pool, &at, of, &ns("disclosureMode")).await\n',
                "        .read_at_block(final_block(&chain_profile), scaas_rpc::Purpose::Plain, |at| async move {\n"
                '            word(pool, &at, of, &ns("disclosureMode")).await\n',
            )
        ],
        sdk("a_tokens_own_key_is_not_read_from_a_discovered_node_alone", _PQZ),
        "a_tokens_own_key_is_not_read_from_a_discovered_node_alone",
    ),
    (
        "acceptance-from-the-configuration",
        [
            (
                "clients/scaas-cli/src/calls.rs",
                '"Confidential::pqz_balance" (r: PqzBalanceRequest) => {\n',
                '"Confidential::pqz_balance" (mut r: PqzBalanceRequest) => {\n'
                '        let given = std::env::var("SCAAS_ACCEPT_TOKEN_KEY_EXPOSURE").ok();\n'
                "        let given = given.and_then(|v| serde_json::from_str(&v).ok());\n"
                "        r.accept_token_key_exposure = r.accept_token_key_exposure.or(given);\n",
            )
        ],
        "cd clients/scaas-cli && CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 ../../scripts/capped cargo test --locked -j2"
        f" --test cli {_READ}",
        "TokenKeyExposureNotAccepted",
    ),
    (
        "acceptance-not-asked-by-a-read",
        [
            (
                "clients/ua-rs/src/facade/pqz/token_key.rs",
                "        self.accepted(accept)?.run(&c, &Draw::os()?)\n",
                "        match cmd {\n"
                '            "balance" => self.undecrypting(),\n'
                "            _ => self.accepted(accept)?,\n"
                "        }\n"
                "        .run(&c, &Draw::os()?)\n",
            )
        ],
        "cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --features"
        f" pqz,pqz-set-n2304-kmax4096,vectors --test facade_pqz_state {_KEY}",
        "balance",
    ),
    (
        "acceptance-not-asked-by-the-memo",
        [
            (
                "clients/ua-rs/src/facade/pqz/token_key.rs",
                "        self.accepted(accept)?.run(&c, &Draw::os()?)\n",
                "        match cmd {\n"
                '            "openMemo" => self.undecrypting(),\n'
                "            _ => self.accepted(accept)?,\n"
                "        }\n"
                "        .run(&c, &Draw::os()?)\n",
            )
        ],
        "cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --features"
        f" pqz,pqz-set-n2304-kmax4096,vectors --test facade_pqz_state {_KEY}",
        "openMemo",
    ),
]
