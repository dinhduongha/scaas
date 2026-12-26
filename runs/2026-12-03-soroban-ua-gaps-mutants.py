# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The `soroban-ua-gaps` round's mutants (owner 2026-12-03): NET-SOR-13 (the shared clientDataJSON grammar, the origin compare),
NET-SOR-09 (a 0-unit pay settles and consumes the ref, owner 2026-12-03; a router fee of 0), NET-SOR-10 (one relayer for both orders), NET-SOR-11 (the TTL extensions), NET-SOR-15 (a
`signed_op`'s deadline against its signed argument) and NET-SOR-12 (a `signed_op`'s consumption read). One chunk per item:
python3 runs/2026-12-03-soroban-ua-gaps-mutants.py check | run <webauthn|amount|relayer|ttl|deadline|consumed>
(each chunk writes its own -<chunk>-mutants.txt)"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib as L

PREFIX = "2026-12-03-soroban-ua-gaps"
UC = "smartcontracts/soroban/contracts/ua-common/src/lib.rs"
SKA = "smartcontracts/soroban/contracts/smart-key-account/src/lib.rs"
TOK = "smartcontracts/soroban/contracts/token/src/lib.rs"
UA_TOK = "smartcontracts/soroban/contracts/token/src/ua.rs"
RF = "smartcontracts/soroban/contracts/relay-fee/src/lib.rs"
DEX = "smartcontracts/soroban/contracts/dex/src/lib.rs"
MAN = "smartcontracts/soroban/contracts/mandate/src/lib.rs"
N = "scaas-node/src/adapters/soroban.rs"
SOR = "cd smartcontracts/soroban && ../../scripts/capped cargo test -j 2 "
NODE = "cd scaas-node && ../scripts/capped cargo test -j 2 --lib "
T_SKA = SOR + "-p scaas-smart-key-account -- passkey"
T_REG = SOR + "-p scaas-ua-registry -- webauthn"
CHUNKS = {
    "webauthn": [
        (
            "grammar: a topOrigin member accepted",
            [(UC, 'if contains(&cd[end..], b"\\"topOrigin\\"") || end + 1 >= n {', "if end + 1 >= n {")],
            T_SKA,
            "passkey_refuses_cross_origin_and_top_origin",
        ),
        (
            "grammar: crossOrigin true accepted, false refused",
            [
                (
                    UC,
                    'const CROSS_FALSE: &[u8] = b",\\"crossOrigin\\":false";',
                    'const CROSS_FALSE: &[u8] = b",\\"crossOrigin\\":true";',
                )
            ],
            T_SKA,
            "passkey_refuses_cross_origin_and_top_origin",
        ),
        (
            "grammar: a topOrigin member accepted, seen by the registry",
            [(UC, 'if contains(&cd[end..], b"\\"topOrigin\\"") || end + 1 >= n {', "if end + 1 >= n {")],
            T_REG,
            "webauthn_cross_origin_refused",
        ),
        (
            "SmartKeyAccount: the registered origin not compared",
            [(SKA, "Some(o) if Bytes::from_slice(env, o) == pk.origin => {}", "Some(_) => {}")],
            T_SKA,
            "passkey_refuses_cross_origin_and_top_origin",
        ),
        (
            "SmartKeyAccount: a prefix of the registered origin accepted (Fable A-1)",
            [
                (
                    SKA,
                    "Some(o) if Bytes::from_slice(env, o) == pk.origin => {}",
                    "Some(o) if o.len() as u32 <= pk.origin.len()\n                && Bytes::from_slice(env, o) == pk.origin.slice(0..o.len() as u32) => {}",
                )
            ],
            T_SKA,
            "passkey_refuses_cross_origin_and_top_origin",
        ),
        (
            "SmartKeyAccount: an empty origin accepted (Fable A-1)",
            [
                (
                    SKA,
                    "Some(o) if Bytes::from_slice(env, o) == pk.origin => {}",
                    "Some(o) if o.is_empty() || Bytes::from_slice(env, o) == pk.origin => {}",
                )
            ],
            T_SKA,
            "passkey_refuses_cross_origin_and_top_origin",
        ),
    ],
    "amount": [
        (
            "settle_pay: a 0-unit pay refused",
            [
                (
                    TOK,
                    "        not_pool(env, to);\n        Self::use_pay_ref(env, from, pay_ref, valid_until);\n",
                    (
                        "        if amount == 0 {\n            panic_with_error!(env, Error::NegativeAmount);\n        }\n"
                        "        not_pool(env, to);\n        Self::use_pay_ref(env, from, pay_ref, valid_until);\n"
                    ),
                )
            ],
            SOR + "-p scaas-token -- zero_pay_cancels_an_earlier_signed_pay",
            "zero_pay_cancels_an_earlier_signed_pay",
        ),
        (
            "settle_pay: a 0-unit pay does not consume the ref",
            [
                (
                    TOK,
                    "        not_pool(env, to);\n        Self::use_pay_ref(env, from, pay_ref, valid_until);\n",
                    (
                        "        not_pool(env, to);\n        if amount != 0 {\n"
                        "            Self::use_pay_ref(env, from, pay_ref, valid_until);\n        }\n"
                    ),
                )
            ],
            SOR + "-p scaas-token -- zero_pay_cancels_an_earlier_signed_pay",
            "zero_pay_cancels_an_earlier_signed_pay",
        ),
        (
            "pay_to_ua: a 0-unit pay does not consume the ref",
            [
                (
                    UA_TOK,
                    (
                        "        Self::use_pay_ref(&env, &from, &pay_ref, valid_until);\n"
                        "        move_funds(&env, &from, &pool(&env), amount);"
                    ),
                    (
                        "        if amount != 0 {\n            Self::use_pay_ref(&env, &from, &pay_ref, valid_until);\n        }\n"
                        "        move_funds(&env, &from, &pool(&env), amount);"
                    ),
                )
            ],
            SOR + "-p scaas-token -- pay_to_ua_zero_cancels_an_earlier_signed_pay",
            "pay_to_ua_zero_cancels_an_earlier_signed_pay",
        ),
        (
            "move_funds: a negative amount not refused",
            [
                (
                    TOK,
                    "    check_amount(env, amount);\n    let b = balance_of(env, from);",
                    "    let b = balance_of(env, from);",
                )
            ],
            SOR + "-p scaas-token -- pay_moves_funds_once_per_ref_and_respects_expiry",
            "pay_moves_funds_once_per_ref_and_respects_expiry",
        ),
        (
            "router relay: a fee of 0 refused",
            [
                (
                    RF,
                    "        payer.require_auth_for_args(signed);\n",
                    (
                        "        payer.require_auth_for_args(signed);\n"
                        "        if amount == 0 {\n            panic_with_error!(&env, Error::BadPayee);\n        }\n"
                    ),
                )
            ],
            SOR + "-p scaas-relay-fee -- relay_with_fee_zero_runs_the_call",
            "relay_with_fee_zero_runs_the_call",
        ),
    ],
    "relayer": [
        (
            "settle: two relayers accepted",
            [
                (
                    DEX,
                    "        if taker.relayer != maker.relayer {\n            panic_with_error!(&env, Error::RelayerMismatch);",
                    "        if false {\n            panic_with_error!(&env, Error::RelayerMismatch);",
                )
            ],
            SOR + "-p scaas-dex -- dex_native_orders_bind_relayer",
            "dex_native_orders_bind_relayer",
        ),
        (
            "settle: the maker's relayer not required",
            [(DEX, "        maker.relayer.require_auth();\n", "")],
            SOR + "-p scaas-dex -- dex_native_orders_bind_relayer",
            "dex_native_orders_bind_relayer",
        ),
    ],
    "ttl": [
        (
            "__check_auth: the instance not extended",
            [
                (
                    SKA,
                    "        env.storage().instance().extend_ttl(30 * DAY, 60 * DAY);\n        Ok(())",
                    "        Ok(())",
                )
            ],
            SOR + "-p scaas-smart-key-account -- check_auth_extends_the_instance_ttl",
            "check_auth_extends_the_instance_ttl",
        ),
        (
            "mandate read: the entry not extended",
            [(MAN, "    if v.is_some() {\n        s.extend_ttl(k, TTL_MIN, TTL_BUMP);\n    }\n", "")],
            SOR + "-p scaas-mandate -- mandate_pay_extends_the_payee_ttl",
            "mandate_pay_extends_the_payee_ttl",
        ),
    ],
    "deadline": [
        (
            "job_tx: an op.valid_until past the signed one accepted",
            [(N, "                if valid_until > signed {", "                if false {")],
            NODE + "signed_op_valid_until_never_past_the_signed_arg",
            "signed_op_valid_until_never_past_the_signed_arg",
        ),
        (
            "signed_valid_until: pay's deadline read at the wrong argument (Fable A-2)",
            [(N, 'b"pay" | b"pay_to_ua" => 4,', 'b"pay" | b"pay_to_ua" => 3,')],
            NODE + "signed_op_valid_until_never_past_the_signed_arg",
            "signed_op_valid_until_never_past_the_signed_arg",
        ),
        (
            "signed_valid_until: pay_to_ua's deadline not read (Fable B-1)",
            [(N, 'b"pay" | b"pay_to_ua" => 4,', 'b"pay" => 4,')],
            NODE + "signed_op_valid_until_never_past_the_signed_arg",
            "signed_op_valid_until_never_past_the_signed_arg",
        ),
        (
            "host_call: a contract mismatch without BAD_PAYLOAD (Fable B-2)",
            [
                (
                    N,
                    '"BAD_PAYLOAD: op targets {} but its call is to {} (NODE-LANE-16)",',
                    '"op targets {} but its call is to {} (NODE-LANE-16)",',
                )
            ],
            NODE + "signed_op_mismatch_is_bad_payload_at_build",
            "signed_op_mismatch_is_bad_payload_at_build",
        ),
        (
            "pay_meta_job: op.salt / op.meta mismatch without BAD_PAYLOAD (Fable re-check R-1)",
            [(N, 'bail!("BAD_PAYLOAD: op.salt / op.meta differ', 'bail!("op.salt / op.meta differ')],
            NODE + "json_copy_mismatch_is_bad_payload",
            "json_copy_mismatch_is_bad_payload",
        ),
        (
            "pay_meta_job: pay_ref mismatch without BAD_PAYLOAD (Fable re-check R-1)",
            [(N, 'bail!("BAD_PAYLOAD: pay_ref != metaPayId', 'bail!("pay_ref != metaPayId')],
            NODE + "json_copy_mismatch_is_bad_payload",
            "json_copy_mismatch_is_bad_payload",
        ),
        (
            "relay_fee_job: op.ref mismatch without BAD_PAYLOAD (Fable re-check R-1)",
            [(N, 'bail!("BAD_PAYLOAD: op.ref != relay_ref', 'bail!("op.ref != relay_ref')],
            NODE + "json_copy_mismatch_is_bad_payload",
            "json_copy_mismatch_is_bad_payload",
        ),
        (
            "signed_valid_until: pay_meta's deadline read at the wrong argument",
            [(N, 'b"pay_meta" => 5,', 'b"pay_meta" => 4,')],
            NODE + "signed_op_valid_until_never_past_the_signed_arg",
            "signed_op_valid_until_never_past_the_signed_arg",
        ),
        (
            "signed_valid_until: relay's deadline read at the wrong argument",
            [(N, 'b"relay" => 7,', 'b"relay" => 6,')],
            NODE + "signed_op_valid_until_never_past_the_signed_arg",
            "signed_op_valid_until_never_past_the_signed_arg",
        ),
        (
            "signed_valid_until: a mandate entry's deadline not read",
            [(N, "                .valid_until?\n", "                .relayer?\n")],
            NODE + "signed_op_valid_until_never_past_the_signed_arg",
            "signed_op_valid_until_never_past_the_signed_arg",
        ),
        (
            "gateway: a BAD_PAYLOAD build refusal reported SIMULATION_REVERT",
            [
                (
                    "scaas-node/src/gateway.rs",
                    '                "TOKEN_NOT_SERVED",\n                "BAD_PAYLOAD",\n',
                    '                "TOKEN_NOT_SERVED",\n',
                )
            ],
            NODE + "the_build_refusal_is_named_and_a_transport_failure_is_503",
            "the_build_refusal_is_named_and_a_transport_failure_is_503",
        ),
    ],
    "consumed": [
        (
            "signed_op_consumed: the nonce entry ignored",
            [
                (
                    N,
                    '        if r["entries"].get(0).is_some() {\n            return Ok(Some(true));',
                    "        if false {\n            return Ok(Some(true));",
                )
            ],
            NODE + "op_consumed_signed_op_reads_the_host_nonce",
            "op_consumed_signed_op_reads_the_host_nonce",
        ),
        (
            "signed_op_consumed: the nonce read as a persistent entry",
            [
                (
                    N,
                    "            durability: ContractDataDurability::Temporary,\n        })\n        .to_xdr_base64",
                    "            durability: ContractDataDurability::Persistent,\n        })\n        .to_xdr_base64",
                )
            ],
            NODE + "op_consumed_signed_op_reads_the_host_nonce",
            "op_consumed_signed_op_reads_the_host_nonce",
        ),
        (
            "signed_op_consumed: ref_used asked of any contract",
            [
                (
                    N,
                    "        if !self.relay_fee.token(token) || *payer != signer {",
                    "        if *payer != signer {",
                )
            ],
            NODE + "op_consumed_signed_op_reads_the_host_nonce",
            "op_consumed_signed_op_reads_the_host_nonce",
        ),
        (
            "signed_op_consumed: ref_used asked for a payer other than the signer (Fable B-4)",
            [
                (
                    N,
                    "        if !self.relay_fee.token(token) || *payer != signer {",
                    "        if !self.relay_fee.token(token) {",
                )
            ],
            NODE + "op_consumed_signed_op_reads_the_host_nonce",
            "op_consumed_signed_op_reads_the_host_nonce",
        ),
        (
            "signed_op_consumed: pay_to_ua's ref not read (Fable B-3)",
            [(N, '(b"pay" | b"pay_to_ua", [p, _, _, r, _])', '(b"pay", [p, _, _, r, _])')],
            NODE + "op_consumed_signed_op_reads_the_host_nonce",
            "op_consumed_signed_op_reads_the_host_nonce",
        ),
        (
            "signed_op_consumed: pay_meta's ref read as its salt (Fable B-3)",
            [
                (
                    N,
                    "(&call.contract_address, p, b32(meta_pay_id(salt, meta))?)",
                    "(&call.contract_address, p, ScVal::Bytes(salt.to_vec().try_into()?))",
                )
            ],
            NODE + "op_consumed_signed_op_reads_the_host_nonce",
            "op_consumed_signed_op_reads_the_host_nonce",
        ),
        (
            "signed_op_consumed: a relay root's call_ref not read (Fable re-check R-2)",
            [
                (
                    N,
                    "            ) if self.relay_fee.router.as_ref() == Some(&call.contract_address) => {",
                    "            ) if false => {",
                )
            ],
            NODE + "op_consumed_signed_op_reads_the_host_nonce",
            "op_consumed_signed_op_reads_the_host_nonce",
        ),
        (
            "signed_op_consumed: a relay off the configured router read (Fable re-check R-2)",
            [
                (
                    N,
                    "            ) if self.relay_fee.router.as_ref() == Some(&call.contract_address) => {",
                    "            ) => {",
                )
            ],
            NODE + "op_consumed_signed_op_reads_the_host_nonce",
            "op_consumed_signed_op_reads_the_host_nonce",
        ),
        (
            "signed_op_consumed: a relay's ref computed without its salt (Fable re-check R-2)",
            [
                (
                    N,
                    "let r = relay_ref(&self.network_id, target, func, inner.as_slice(), &salt);",
                    "let r = relay_ref(&self.network_id, target, func, inner.as_slice(), &[0; 32]);",
                )
            ],
            NODE + "op_consumed_signed_op_reads_the_host_nonce",
            "op_consumed_signed_op_reads_the_host_nonce",
        ),
        (
            "signed_op_consumed: an answer without latestLedger read as no entry",
            [
                (
                    N,
                    '        .to_xdr_base64(Limits::none())?;\n        let r = self.rpc("getLedgerEntries", json!({"keys": [k]})).await?;\n        if r.get("latestLedger").is_none() {',
                    '        .to_xdr_base64(Limits::none())?;\n        let r = self.rpc("getLedgerEntries", json!({"keys": [k]})).await?;\n        if false {',
                )
            ],
            NODE + "op_consumed_signed_op_reads_the_host_nonce",
            "op_consumed_signed_op_reads_the_host_nonce",
        ),
        (
            "op_consumed: a signed_op left unknown",
            [
                (
                    N,
                    '        if matches!(job.kind.as_deref(), None | Some("signed_op")) {\n            return match job.op.as_ref() {',
                    "        if false {\n            return match job.op.as_ref() {",
                )
            ],
            NODE + "op_consumed_signed_op_reads_the_host_nonce",
            "op_consumed_signed_op_reads_the_host_nonce",
        ),
    ],
}

if __name__ == "__main__":
    L.G.takes(("check", "run"), CHUNKS)
    mode = sys.argv[1] if len(sys.argv) > 1 else "check"
    if mode == "check":
        bad = L.check([m for c in CHUNKS.values() for m in c])
        print("\n".join(bad) or f"{sum(map(len, CHUNKS.values()))} mutants load")
        sys.exit(1 if bad else 0)
    if mode == "run" and len(sys.argv) == 3 and sys.argv[2] in CHUNKS:
        sys.exit(L.run(sys.argv[2], CHUNKS[sys.argv[2]], None, PREFIX))
    print("modes: check | run <" + "|".join(CHUNKS) + ">")
    sys.exit(2)
