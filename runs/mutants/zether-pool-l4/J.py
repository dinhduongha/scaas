# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The pre-merge review's ua-rs rows (C-1: the hidden withdraw's `keyEpoch`; X-3: the token's request count through both doors).
_G = "clients/ua-rs/src/wallet/pool/group_record.rs"
_Z = "clients/ua-rs/src/facade/zether_pool/cmd.rs"
_P = "clients/ua-rs/src/facade/pqz_pool/cmd.rs"
_COUNT = '            let (registered, count) = (f.word("registered")?, f.u32("count")?);'
_OF = '            let (registered, count) = (f.word("registered")?, record.seq);'
_COSIGN = '                f.u32("count")?,\n            )?)})'
_COSIGN_OF = '                request_record(f.v("record")?)?.seq,\n            )?)})'


def _ua(args):
    return f"cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features vectors {args}"


TASKS["J"] = [
    ("epoch-only-with-the-copy", [("clients/ua-rs/src/wallet/pool/withdraw.rs", "args.auditor.map_or(0, |au| au.epoch)", "y_a.and(args.auditor).map_or(0, |au| au.epoch)")], _ua("--test zether_pool_withdraw hidden_copy_follows_auditor_copy"), "full false, auditorCopy false"),
    ("group-request-below-the-count", [(_G, "record.seq != count", "record.seq < count")], _ua("--test zether_pool_display"), "group pubreq: count"),
    ("zether-group-door-ignores-the-count", [(_Z, _COUNT, _OF)], _ua("--test zether_pool_display group_request_at_the_count_alone"), "poolSignGroupRequest: seq"),
    ("zether-cosign-door-ignores-the-count", [(_Z, _COSIGN, _COSIGN_OF)], _ua("--test zether_pool_display group_request_at_the_count_alone"), "poolCosignPaymentRequest: seq"),
    ("pqz-group-door-ignores-the-count", [(_P, _COUNT, _OF)], _ua("--test pqz_pool_typed group_request_at_the_count_alone"), "poolSignGroupRequest: seq"),
    ("pqz-cosign-door-ignores-the-count", [(_P, _COSIGN, _COSIGN_OF)], _ua("--test pqz_pool_typed group_request_at_the_count_alone"), "poolCosignPaymentRequest: seq"),
]
