# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 12 (ZAP-0053's issuance check, ZAP-0074's published-request row, ZAP-0054's kemPkHash word): each killed by its
# test of tests/zether_pool_issue.rs.
_I = f"{UA}/src/wallet/pool/issue.rs"
_P = f"{UA}/src/wallet/pool.rs"
_T12 = ua_test("--test zether_pool_issue")
_KEMHASH = "        if r.kem_pk_hash != [0; 32] && r.kem_pk_hash != *registered {\n            return Err(Error::KemHashMismatch);\n        }\n"

# Task 19 (ZAP-0075) added the shown terms: the signing head spans lines, and the shown check sits between the word
# check and the signature; the mutations are unchanged.
_SIGN_HEAD = (
    "    fn sign(\n        &self,\n        key: &UaKey,\n        r: &PaymentRequestRecord,\n        registered: &Word,\n"
    + "        shown: &RequestShown,\n    ) -> Result<Vec<u8>> {\n"
)
_SHOWN = "        request_shown(shown, r)?;\n"

TASKS["12"] = [
    (
        "iss-kem-hash-unchecked",
        [
            (
                _I,
                "        if crate::keccak256(&kem_pk) != *registered {\n            return Err(Error::KemHashMismatch);\n        }\n",
                "",
            )
        ],
        _T12,
        "two_member_msig_only_the_publishing_seed_issues",
    ),
    (
        "iss-ak-from-shared-branch",
        [
            (
                _P,
                "        } else {\n            self.ivk_seed_v(ps, version)?\n        };",
                "        } else {\n            self.ivk_seed(ps)?\n        };",
            )
        ],
        _T12,
        "a_k of version 7, k 2",
    ),
    (
        "pubreq-signed-before-check",
        [
            (
                _I,
                _SIGN_HEAD,
                _SIGN_HEAD + "        return signed(key, r);\n",
            )
        ],
        _T12,
        "published_record_from_another_seed_refused",
    ),
    (
        "pubreq-ak-unchecked",
        [(_I, "        if r.a_k != a_k {\n            return Err(Error::Argument);\n        }\n", "")],
        _T12,
        "published_record_from_another_seed_refused",
    ),
    (
        # re-anchored after B6: its own-seed check sits between the shown terms and the signature
        "pubreq-kemhash-any-value-signed",
        [(_I, _KEMHASH + _SHOWN + "        // the address against", _SHOWN + "        // the address against")],
        _T12,
        "published_record_kem_pk_hash_word",
    ),
    (
        "pubreq-cosigner-kemhash-unchecked",
        [(_I, "*registered == [0; 32] || (r.kem_pk_hash != [0; 32] && r.kem_pk_hash != *registered)", "*registered == [0; 32]")],
        _T12,
        "cosigner_kem_pk_hash_word",
    ),
]
