# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 21 (PQP-0113, PQP-0104; VS-0002, VS-0003): what requestId binds and the checks before a verifier request is signed, each
# killed by its named test, run alone (feature vectors), with that test's own failure text.
_V21 = f"{UA}/src/facade/pqz_pool/verdict.rs"


def _t21(name):
    return ua_test(f"--features vectors --test pqz_pool_verify_request -- --exact {name}")


TASKS["21"] = [
    (
        "request-version-tag-unbounded",
        [
            (
                _V21,
                "    ok.then_some(()).ok_or(Error::Argument)\n",
                "    (ok || !sig.is_null()).then_some(()).ok_or(Error::Argument)\n",
            )
        ],
        _t21("a_version_tag_over_8_bytes_is_in_no_request"),
        "a request's, member false",
    ),
    (
        "request-id-drops-epoch",
        [
            (
                _V21,
                "                Some(ty) => out.extend(encode_atom(ty, self.r.get(name))?),\n",
                '                Some("uint32") => out.extend([0; 32]),\n                Some(ty) => out.extend(encode_atom(ty, self.r.get(name))?),\n',
            )
        ],
        _t21("request_id_moves_with_each_bound_field"),
        "assertion `left == right` failed",
    ),
    (
        "request-skips-statement-rebuild",
        [(_V21, "    if built.stmt != p.stmt {\n", "    if built.stmt.is_empty() {\n")],
        _t21("request_not_signed_when_the_statement_check_fails"),
        "mtxPoolWithdraw",
    ),
    (
        "request-skips-proof-verify",
        [
            (
                _V21,
                "    valid.map_err(|e| named(e, Error::ProofNotValid))?;\n",
                "    let _ = valid.map_err(|e| named(e, Error::ProofNotValid));\n",
            )
        ],
        _t21("handed_proof_with_one_change_and_recomputed_hash_not_signed"),
        "mtxPoolWithdraw",
    ),
    (
        "disclose-any-subject",
        [(_V21, "if (subject != built.party && Some(subject) != built.relayer)\n        ||", "if")],
        _t21("disclose_refused_for_sender_role_relayer_and_auditor_without_copy"),
        "a relayer",
    ),
    (
        "recipient-taken-from-the-caller",
        [
            (
                _V21,
                "let (cw, recipient) = (lanes(&[*c0, *c1].concat())?, landed(recipient)?);\n                if to.ua != recipient {",
                "let (cw, recipient) = (lanes(&[*c0, *c1].concat())?, landed(recipient).map(|_| to.ua)?);\n                if to.ua != recipient {",
            )
        ],
        _t21("step_b_and_link_recipient_read_from_the_record"),
        "another recipient landed",
    ),
]
