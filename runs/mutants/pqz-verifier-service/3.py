# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 3: requestId and the digests a request's subject signs (VS-0002, VS-0003, VS-0080)."""

_P = f"{SVC}/src/lean.rs"
_A = f"{SVC}/src/auth.rs"
_R = f"{SVC}/tests/lean_ids.rs"
_DEBIT = "debit_digest(th, plan.op(), &head, None, [body, proof]"
_NAMED = "tuple(&[t, fixed(n.ua), word(n.key_version), word(n.check)])"
_WORDS = "[n.ua, word(n.key_version), word(n.check.into())]"


def _m(name, path, old, new, file, test):
    return (name, [(path, old, new)], svc(file, test), test)


def _digest(name, old, new, test):
    return _m(name, _A, old, new, "--lib", f"auth::tests::{test}")


TASKS["3"] = [
    _m(
        "request-id-covers-auth-field",
        _P,
        "self.tuple(false)",
        "self.tuple(true)",
        "lean_ids",
        "request_id_ignores_the_authentication_field",
    ),
    _m(
        "request-id-drops-expires-at",
        _P,
        "word(self.expires_at),",
        "word(if auth { self.expires_at } else { 0 }),",
        "lean_ids",
        "request_id_moves_with_expires_at",
    ),
    *(
        _m(
            f"request-id-drops-an-auditor-field-{k}",
            _P,
            _NAMED,
            _NAMED.replace(old, new),
            "--lib",
            "lean::tests::request_id_moves_with_each_auditor_field",
        )
        for k, old, new in [
            ("ua", "fixed(n.ua)", "fixed(B256::ZERO)"),
            ("key-version", "word(n.key_version)", "word(0u8)"),
            ("check", "word(n.check)", "word(0u8)"),
        ]
    ),
    _m(
        "payment-args-without-the-auditor",
        _P,
        _NAMED,
        "tuple(&[t])",
        "lean_ids",
        "payment_request_rows_agree",
    ),
    _digest(
        "auth-digest-drops-proof-hash",
        _DEBIT,
        _DEBIT.replace("proof", "B256::ZERO"),
        "pqz_auth_digest_equals_the_statement_vectors",
    ),
    _digest(
        "auth-digest-fixed-op-byte",
        _DEBIT,
        _DEBIT.replace("plan.op()", "1"),
        "single_transfer_auth_over_op_byte_7_is_another_digest",
    ),
    *(
        _digest(
            f"auth-digest-drops-an-auditor-word-{k}",
            _WORDS,
            _WORDS.replace(old, "B256::ZERO"),
            "pqz_auth_digest_moves_with_each_auditor_word",
        )
        for k, old in [("ua", "n.ua"), ("key-version", "word(n.key_version)"), ("check", "word(n.check.into())")]
    ),
    _digest(
        "tax-auth-digest-drops-tax-class",
        "(keccak256(PQZ_TAX_AUTH), Some(t.taxClass))",
        "(keccak256(PQZ_TAX_AUTH), None)",
        "tax_auth_digest_moves_with_a_block_word_and_with_tax_class",
    ),
    _digest(
        "tax-auth-body-from-byte-640",
        "let (head, body) = cut(st, TAX_HEADER);",
        "let (head, body) = (cut(st, TAX_HEADER).0, cut(st, HEADER).1);",
        "tax_auth_digest_equals_typed_ops_row",
    ),
    _digest(
        "request-digest-drops-verifier",
        "verifier: self.verifier,",
        "verifier: B256::ZERO,",
        "request_digest_equals_l3s_rows",
    ),
    _m(
        "reader-accepts-a-row-with-another-id",
        _R,
        """j!(r.id) != row["requestId"] || """,
        "",
        "lean_ids",
        "payment_request_rows_agree",
    ),
]
