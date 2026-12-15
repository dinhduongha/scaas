# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 22 (ZAP-0053's recovery, ZAP-0074's poolRecover): part 1, zether-prover's pool branch of the transfer recovery
# (tests/recover.rs, feature hazmat); the later parts' mutants follow on ua-rs's recovery.
_ZA = "clients/zether-prover/src/api.rs"
_ZREC = "cd clients/zether-prover && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features hazmat --test recover pool_branch"
_MARK = (
    "                if ml[0].to_ua != [0u8; 32] {\n"
    "                    return Err(\n"
    "                        \"a transfer to the pool's sink whose memo names a toUA (not 0)\".into(),\n"
    "                    );\n"
    "                }\n"
)
TASKS["22"] = [
    ("rec-pool-branch-marker-unchecked", [(_ZA, _MARK, "")], _ZREC, "pool marker"),
    (
        # the pool branch answers from the memo before the rebuilt record is compared with the stored one
        "rec-pool-branch-record-unchecked",
        [
            (
                _ZA,
                _MARK,
                _MARK + '                return Ok(json!({"legs": [{"amount": ml[0].amount.to_string()}], "bundles": hx(r)}));\n',
            )
        ],
        _ZREC,
        "pool record",
    ),
    (
        "rec-pool-branch-for-any-receiver",
        [
            (
                _ZA,
                "                && encode_point::<C>(&ys[0]) == crate::pool::h_pool_bytes(&h.chain_uid, &h.token);",
                "                && ml[0].to_ua == [0u8; 32];",
            )
        ],
        _ZREC,
        "an ordinary receiver with toUA 0",
    ),
]
