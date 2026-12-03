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
                "                let proved = call(&sdk, key, cmd, &req).await?;\n",
                (
                    "                let proved = call(&sdk, key, cmd, &req).await?;\n"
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
                "                    Some(serde_json::to_value(q).map_err(|_| SdkError::Internal)?)\n",
                (
                    "                    super::verdict_of(&sdk, &q).await?;\n"
                    "                    Some(serde_json::to_value(q).map_err(|_| SdkError::Internal)?)\n"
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
                '    if (field(&x.slot0, "pqzVerifyMode") == 1 && field(&x.slot0, "pqzOwnKey") == 0)\n',
                '    if (field(&x.slot0, "pqzVerifyMode") == 1 && false)\n',
            )
        ],
        TP + "offchain_shared_scope_or_opening_refused",
    ),
    (
        "XPQZ2-2 opening accepted",
        [(P, '        || field(&x.slot0, "pqzOpening") == 1\n', "        || false\n")],
        TP + "offchain_shared_scope_or_opening_refused",
    ),
]

if __name__ == "__main__":
    task = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1].startswith("t5") else None
    if task:
        del sys.argv[1]
    mutants_lib.main(task or "t5a", {"t5a": T5A}.get(task or "t5a", T5A))
