# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 6: the records of the PQZ pool. The container both pools share is runs/mutants/zether-pool-l4/{5,6,A,H,K,M}.py's.
_R = "clients/scaas-sdk/src/confidential/pqz_pool/records.rs"
_H = "clients/scaas-sdk/src/confidential/pool_shelf.rs"
_T = "--lib pqz_pool::records::tests"
_PLAIN = sdk_test(f"{_T}::pool_records_without_user_profile")
_NAMED = sdk_test(f"{_T}::names_read_back")
_OF_UA = "            Dedications | Attestation | ViewCheck | OwedStep | Payment"
_PLAINLY = "&String::from_utf8(json_bytes(v)?.to_vec()).unwrap_or_default()"
TASKS["6"] = [
    ("records-written-plain", [(_R, "&seal(h, kind, pool, v)?).await", f"{_PLAINLY}).await")], _PLAIN, "in clear"),
    (
        "payment-id-named-as-it-is",
        [(_R, "    digits(&scaas_ua::keccak256(s.as_bytes()))", "    s.to_owned()")],
        _NAMED,
        "a payment's id",
    ),
    (
        "ua-record-under-the-pool",
        [(_R, _OF_UA, _OF_UA.replace("Attestation | ", ""))],
        sdk_test(f"{_T}::records_of_the_ua"),
        "Attestation",
    ),
    (
        "deposit-and-change-one-name",
        [(_R, 'Id::Leaf(i) => format!("l{i}"),', 'Id::Leaf(i) => format!("d{i}"),')],
        _NAMED,
        "names_read_back",
    ),
    (
        "items-in-zethers-tree",
        [(_R, 'const ITEM: &\'static str = "q";', 'const ITEM: &\'static str = "";')],
        sdk_test(f"{_T}::pool_records_with_user_profile", SDK_FEATURES + ",user-profile,test-hooks"),
        "is_empty()",
    ),
    (
        "hidden-set-written-to-the-store",
        [
            (
                _H,
                "            Some((_, s)) if same(s) => Some(id.to_owned()),",
                "            Some((_, s)) if same(s) => None,",
            )
        ],
        sdk_test(f"{_T}::hidden_set_keeps_in_the_session_alone"),
        "assertion `left == right` failed",
    ),
]
