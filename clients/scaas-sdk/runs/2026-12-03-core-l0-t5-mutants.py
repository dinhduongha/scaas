# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""core-l0 fix round T5 mutants (FIXPLAN §2 T5; ARCH-POS-23):
python3 clients/scaas-sdk/runs/2026-12-03-core-l0-t5-mutants.py check | run [name…]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib

mutants_lib.PREFIX = "2026-12-03-core-l0-"
mutants_lib.NOT_CODE = [":!clients/scaas-sdk/runs/*-mutants.txt"]

D = "clients/scaas-sdk/src/confidential/pqz_debit.rs"
Z = "clients/scaas-sdk/src/confidential/zether.rs"
P = "clients/scaas-sdk/src/confidential/pqz.rs"
M = "clients/scaas-sdk/src/confidential/mod.rs"
S = "clients/scaas-sdk/src/op/submit.rs"
F = "--locked --features zether,pqz,pqz-set-n2304-kmax4096"
TP = f"cd clients/scaas-sdk && ../../scripts/capped cargo test {F} --test confidential_pqz "
TZ = f"cd clients/scaas-sdk && ../../scripts/capped cargo test {F} --test confidential "
TL = f"cd clients/scaas-sdk && ../../scripts/capped cargo test {F} --lib "
T5A = [
    (
        "head read back after the prove call",
        [
            (
                D,
                "                let proved = key.call(&sdk, (r.slot0, r.psid), cmd, &req).await?;\n",
                (
                    "                let proved = key.call(&sdk, (r.slot0, r.psid), cmd, &req).await?;\n"
                    "                let _ = crate::op::head(&evm(&sdk, &d.chain)?.2).await?;\n"
                ),
            )
        ],
        TP + "prepare_requests_equal_for_every_outcome",
    ),
    (
        "verdict request back into prepare",
        [
            (
                D,
                "                        Some(requested(c, of, op, (&stmt, &proof), &ua, &mut d.review)?)\n",
                (
                    "                        let q = requested(c, of, op, (&stmt, &proof), &ua, &mut d.review)?;\n"
                    "                        let v = serde_json::from_value(q.clone()).map_err(|_| SdkError::Internal)?;\n"
                    "                        super::verdict_of(&sdk, &v).await?;\n"
                    "                        Some(q)\n"
                ),
            )
        ],
        TP + "offchain_verdict_asked_at_submit",
    ),
    (
        "read half dropped from zether.rs only",
        [
            (
                Z,
                "                let prepared = Op::build(&sdk, d, None, reads, None)?;\n",
                "                let _ = reads;\n                let prepared = Op::prepare(&sdk, d).await?;\n",
            )
        ],
        TZ + "zether_prepare_requests_equal_for_every_outcome",
    ),
    (
        "the structural guard blind to the prove call",
        [(M, '        "call(&sdk, key",\n', '        "call(&sdk, keyX",\n')],
        TL + "confidential::order::the_guard_finds_a_request_after_the_call",
    ),
    (
        "a row without its verdict sent",
        [
            (
                S,
                "    if row.verdict.is_some() {\n        return Err(SdkError::VerdictRefused);\n",
                "    if false {\n        return Err(SdkError::VerdictRefused);\n",
            )
        ],
        TP + "offchain_verdict_asked_at_submit",
    ),
    (
        "the verdict not attached at submit",
        [
            (
                S,
                '        .insert("pqzVerdict".into(), v);\n',
                '        .insert("pqzVerdict".into(), {\n            let _ = v;\n            part("extra")?["pqzVerdict"].clone()\n        });\n',
            )
        ],
        TP + "offchain_verdict_asked_at_submit",
    ),
    (
        "XPQZ2-2 shared scope accepted",
        [
            (
                P,
                "    let class = super::pqz_audit::class_of(&x.slot0)?;\n",
                "    let class = super::pqz_audit::class_of(&x.slot0).unwrap_or(super::pqz_audit::Class::TokenKey);\n",
            )
        ],
        TP + "a_shared_scope_without_the_opening_is_no_token",
    ),
    (
        # 2026-12-30: a token with the opening is used under its split relation, and under no other
        "XPQZ2-2 opening accepted under the plain relation",
        [
            (
                P,
                "    if (r.psid == PQZL_SPLIT_ID) != class.opening() {\n",
                "    if r.psid == PQZL_SPLIT_ID && !class.opening() {\n",
            )
        ],
        TP.replace("--test ", "--features user-profile,test-hooks --test ") + "the_relation_goes_with_the_opening",
    ),
]

T5B = [
    (
        "CZT-7 a burn takes the auditor key again",
        [(Z, "match !burn && auditor_on(r.auditor_mode", "match auditor_on(r.auditor_mode")],
        TZ + "zether_auditor_choice",
    ),
    (
        "CZT-7 the choice ignored (the mode decides)",
        [
            (Z, "        (0, None | Some(Omit)) | (2, Some(Omit)) => Ok(false),\n", "        (0, _) => Ok(false),\n"),
            (
                Z,
                "        (1 | 2, None | Some(Include)) => y_aud.map(|_| true).ok_or(SdkError::Argument),\n",
                "        (1 | 2, _) => y_aud.map(|_| true).ok_or(SdkError::Argument),\n",
            ),
        ],
        TZ + "zether_auditor_choice",
    ),
    (
        "CZT-8 the auditor's exclusion dropped",
        [
            (
                Z,
                "                            exclude.push(hex(&n));\n",
                "",
            )
        ],
        TZ + "zether_auditor_never_a_decoy",
    ),
    (
        "ZP-CZT-3 cap 17",
        [
            (
                Z,
                "(1..=zether_prover::zether::MAX_RECIPIENTS as u64).contains(&n)",
                "(1..=zether_prover::zether::MAX_RECIPIENTS as u64 + 1).contains(&n)",
            )
        ],
        TZ + "zether_leg_count_refused_before_any_request",
    ),
    (
        "ZP-CZT-6 a COMPACT token's single transfer accepted",
        [
            (
                Z,
                '                if p.cmd == "proveTransfer" && r.disclosure_mode == 1 {\n',
                "                if false {\n",
            )
        ],
        TZ + "zether_compact_token_refuses_the_single_transfer",
    ),
]

ZA = "clients/zether-prover/src/api.rs"
ZE = "clients/zether-prover/src/envelope.rs"
ZW = "clients/zether-prover/src/wasm.rs"
TC = "cd clients/zether-prover && ../../scripts/capped cargo test --locked "
T5C = [
    (
        "CZT-6 the identity accepted as Y",
        [(ZA, "    if y.is_zero() {\n", "    if false {\n")],
        TC + "--test call_with_key encrypt_and_shield_refuse_the_identity_key",
    ),
    (
        "CZT-9 a multi payload of 0 or 17 legs accepted",
        [(ZE, "    if !(1..=crate::zether::MAX_RECIPIENTS).contains(&m) {\n", "    if false {\n")],
        TC + "--test typed_ops named_call_refuses_a_leg_count_out_of_range",
    ),
    (
        "ZP-CZT-7 the wasm request unbounded",
        [(ZW, "    bounded(&input)?;\n", "    let _ = bounded;\n")],
        "cd clients/zether-prover && ../../scripts/capped ./wasm-smoke.sh",
    ),
]

UH = "clients/ua-rs/src/pqz3k/handle.rs"
UF = "clients/ua-rs/src/facade/pqz.rs"
TU = "cd clients/ua-rs && ../../scripts/capped cargo test --locked --features vectors "
T5D = [
    (
        "CPZ-2 the auditor's KEM key unchecked",
        [
            (
                UH,
                (
                    "                if a.kem_pk.len() != crate::ua_portable::KEM_PK_LENGTH\n"
                    "                    || a.kem_pk.first() != Some(&1)\n"
                ),
                "                if false\n",
            )
        ],
        TU + "--test pqz3k handle::opening_rejects_through_the_handle",
    ),
    (
        "CPZ-5 the handle proves R_REG under the PQZH id",
        [(UH, "        if *id != pqz_ffi::PQZL_ID {\n", "        if false {\n")],
        TU + "--test pqz3k handle::prove_reg_proves_the_handles_own_record",
    ),
    (
        "CPZ-5 the facade takes the PQZH id for R_REG",
        [(UF, "            .filter(|id| *id == PQZL_ID)\n", "            .filter(|_| true)\n")],
        TU + "--test facade_pqz set_mismatch_refused",
    ),
]

TASKS = {"t5a": T5A, "t5b": T5B, "t5c": T5C, "t5d": T5D}

if __name__ == "__main__":
    task = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1].startswith("t5") else None
    if task:
        del sys.argv[1]
    mutants_lib.main(task or "t5a", TASKS[task or "t5a"])
