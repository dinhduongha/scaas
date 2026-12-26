# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Fix group F of the Codex review of 2026-12-22 (with PQZ L3's custody API): the token's count on the group's two request
# calls (row 12), the cosigner's check over the record it is asked, never a digest, and the record the member confirmed.
_CU = "clients/ua-rs/src/wallet/pool/custody.rs"
_COUNT = "if r.seq != count {\n            return Err(Error::Argument);\n        }\n        // a zero"


def _ua(suite, test):
    f = f"zether,vectors,fam-evm --test zether_pool_{suite}"
    return f"cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features {f} -- {test}"


_REC = "check_rebuilds_the_record_it_is_asked"
_ATT = sdk_test("--lib confidential::pool_custody::tests::custody_attest_rows", POOL)
TASKS["F"] = [
    ("cosign-count-unchecked", [("clients/ua-rs/src/wallet/pool/issue.rs", _COUNT, _COUNT.replace("r.seq != count", "r.seq != count && false"))], _ua("issue", "cosigner_kem_pk_hash_word"), "at count"),
    ("group-count-unchecked", [("clients/ua-rs/src/wallet/pool/group_record.rs", " || record.seq != count {", " || (record.seq != count && false) {")], _ua("display", "group_published_request_row"), "group pubreq: count"),
    ("custody-depositor-unchecked", [(_CU, 'if word_of("bytes32", get(deposit, "depositor")?)? != *msig {', "if false {")], _ua("custody", _REC), "depositor"),
    ("custody-chain-word-unchecked", [(_CU, 'if word_of("bytes32", get(deposit, "chainUid")?)? != d.chain_uid {', "if false {")], _ua("custody", _REC), "chainUid"),
    ("custody-unconfirmed-attests", [("clients/scaas-sdk/src/confidential/pool_custody.rs", "if confirmed.is_null() {", "if false {")], _ATT, "custody_attest_rows"),
]
