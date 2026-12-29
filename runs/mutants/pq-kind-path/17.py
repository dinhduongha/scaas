# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 17 (KP-15, a check of built behaviour): the start check reads another ML-DSA kind's verifier.
_T17 = "cd scaas-pqz-verifier && ../scripts/capped cargo test --test usable -- the_cache_follows_the_key_s_own_kind"
TASKS["17"] = [
    (
        "another-kinds-verifier",
        [("scaas-pqz-verifier/src/lib.rs", '''        let verifier = read_at(at, holder, IUARegistry::verifierOfCall { kind }).await?;''', '''        let other = if kind == MLDSA44 { MLDSA65 } else { MLDSA44 };
        let verifier = read_at(at, holder, IUARegistry::verifierOfCall { kind: other }).await?;''')],
        _T17,
        "test the_cache_follows_the_key_s_own_kind ... FAILED",
    ),
]
