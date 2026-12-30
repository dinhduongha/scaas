# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 12a: a scoped PQZ key registered, its two writes given to the caller (PQP-0143 point 7)."""

_A = f"{SDK}/src/account/scoped_key.rs"
_WRITES = "a_scoped_key_is_given_write_by_write"
_SCOPE = "a_scoped_key_is_of_the_scope_its_token_reads"
_PROOF = "a_scoped_key_keeps_its_one_proof"

TASKS["12a"] = [
    (
        "scoped-pop-of-another-scope",
        [(_A, 'json!({"ua": row.ua, "scope": row.scope,', 'json!({"ua": row.ua, "scope": hex(&[0x5a; 20]),')],
        sdk(_WRITES),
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
        sdk(_WRITES),
        "the review made something",
    ),
    (
        "signed-over-another-review",
        [(_A, "if now != review {", "if false && now != review {")],
        sdk(_WRITES),
        'left: "Ok"',
    ),
    (
        "second-write-before-the-first-is-final",
        [(_A, "        final_block(&chain_profile),\n", "        BlockChoice::Latest,\n")],
        sdk(_WRITES),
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
        sdk(_SCOPE),
        "own key: false",
    ),
    (
        "exposure-not-in-the-scoped-review",
        [(_A, "    review.extend(accept.as_ref().map(shown));\n", "    let _ = (&accept, shown);\n")],
        sdk(_SCOPE),
        "the acceptance is shown",
    ),
    (
        "new-proof-after-the-restart",
        [
            (
                _A,
                "    let kept = state::kept_scoped_key(sdk, &id).await?.and_then(|k| k.pop);\n",
                "    let kept: Option<String> = None;\n",
            )
        ],
        sdk(_PROOF),
        "another proof of one version",
    ),
    (
        "over-before-its-last-block",
        [(_A, "None if now.number >= row.valid_until_block =>", "None if now.number + 1 >= row.valid_until_block =>")],
        sdk(_PROOF),
        "ended before its last block is final",
    ),
]
