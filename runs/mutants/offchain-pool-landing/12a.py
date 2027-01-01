# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 12a: a scoped PQZ key registered, its two writes given to the caller (PQP-0143 point 7)."""

_A = f"{SDK}/src/account/scoped_key.rs"
_WRITES = "a_scoped_key_is_given_write_by_write"
_SCOPE = "a_scoped_key_is_of_the_scope_its_token_reads"
_PROOF = "a_scoped_key_keeps_its_one_proof"


def _both(test):
    """One of the three: their module is of builds with both pools, which with `vectors` too pass capped's 3 GB."""
    return sdk(test, more=",zether-anon").replace(",vectors", "")


TASKS["12a"] = [
    (
        "scoped-pop-of-another-scope",
        [(_A, 'json!({"ua": row.ua, "scope": row.scope,', 'json!({"ua": row.ua, "scope": hex(&[0x5a; 20]),')],
        _both(_WRITES),
        "no record of this scope",
    ),
    (
        "registration-signed-before-the-review",
        [
            (
                _A,
                "async move { Ok(reviewed(&sdk, &req).await?.0) }",
                "async move {\n"
                "                let (v, p) = reviewed(&sdk, &req).await?;\n"
                "                signed(&sdk, &req.chain, &p).await?;\n"
                "                Ok(v)\n"
                "            }",
            )
        ],
        _both(_WRITES),
        "the review made something",
    ),
    (
        "signed-over-another-review",
        [(_A, "if now != review {", "if false && now != review {")],
        _both(_WRITES),
        'left: "Ok"',
    ),
    (
        "second-write-before-the-first-is-final",
        [(_A, "        final_block(&chain_profile),\n", "        BlockChoice::Latest,\n")],
        _both(_WRITES),
        "given before the first one's record is final",
    ),
    (
        "shared-scope-written-as-the-tokens",
        [
            (
                _A,
                "    let scope = space.scope.ok_or(SdkError::Argument)?;\n",
                "    let shared = space.scope.ok_or(SdkError::Argument)?.is_zero();\n"
                "    let scope = if shared { Address::from(token) } else { space.scope.unwrap_or_default() };\n",
            )
        ],
        _both(_SCOPE),
        "own key: false",
    ),
    (
        "exposure-not-in-the-scoped-review",
        [(_A, "    review.extend(accept.as_ref().map(shown));\n", "    let _ = (&accept, shown);\n")],
        _both(_SCOPE),
        "the acceptance is shown",
    ),
    (
        "new-proof-after-the-restart",
        [
            (
                _A,
                "    let pop = match kept {\n",
                "    let pop = match kept.filter(|_| false) {\n",
            )
        ],
        _both(_PROOF),
        "another proof of one version",
    ),
    (
        "over-before-its-last-block",
        [
            (
                _A,
                "None if now.number >= row.last_signed.max(row.valid_until_block) =>",
                "None if now.number + 1 >= row.last_signed.max(row.valid_until_block) =>",
            )
        ],
        _both(_PROOF),
        "ended before its last block is final",
    ),
]
