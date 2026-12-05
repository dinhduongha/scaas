# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""chain-uid-derived T7a (plan 2026-12-02-chain-uid-derived): each mutant breaks one part of NET-ALL-22's non-EVM word, in
ua-rs's helper or in the SDK's check at Sdk::open, and must fail its named test (runs/mutants_lib.py on
scripts/mutant_guard.py: baseline first, every file restored byte for byte, a target differing from HEAD refused):
python3 runs/2026-12-02-chain-uid-derived-t7a-mutants.py check | run [name ...]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

UA = "clients/ua-rs/src/lib.rs"
CFG = "clients/scaas-sdk/src/config.rs"
LIB = "clients/scaas-sdk/src/lib.rs"
KAT = "cd clients/ua-rs && ../../scripts/capped cargo test --locked --test chain_uid"
SDK = "cd clients/scaas-sdk && ../../scripts/capped cargo test --locked -j2 --test family_words"
CHECK = """            if let Some(w) = config::family_word(p.family, p.family_params.as_ref())? {
                if text::unhex(&p.chain_uid.to_ascii_lowercase())?.as_slice() != w.as_slice() {
                    return Err(SdkError::Argument);
                }
            }"""
MUTANTS = [
    (
        "the chain_uid check removed",
        [(LIB, CHECK, "")],
        SDK,
        "the_old_shapes_are_refused",
    ),
    (
        "a profile without its params accepted",
        [
            (
                CFG,
                "Family::Algorand, _) => {\n            return Err(crate::SdkError::Argument)\n        }",
                "Family::Algorand, _) => {\n            return Ok(None)\n        }",
            )
        ],
        SDK,
        "the_old_shapes_are_refused",
    ),
    (
        "the helper hashes the label solana whatever its argument",
        [(UA, ".chain_update(label.as_bytes())", '.chain_update(b"solana")')],
        KAT,
        "chain_uid_family_kat",
    ),
    (
        "the label without its separator",
        [(UA, "        .chain_update([0u8])\n        .chain_update(identity)", "        .chain_update(identity)")],
        KAT,
        "chain_uid_family_kat",
    ),
    (
        "chain id 1 instead of 0",
        [
            (
                UA,
                "    chain_uid_raw(&g, &[0u8; 32])\n}",
                "    let mut one = [0u8; 32];\n    one[31] = 1;\n    chain_uid_raw(&g, &one)\n}",
            )
        ],
        KAT,
        "chain_uid_family_kat",
    ),
    (
        "Soroban compared without the derivation",
        [
            (
                CFG,
                "    Ok(Some(scaas_ua::chain_uid_family(label, &identity)))",
                '    Ok(Some(if label == "soroban" { identity } else { scaas_ua::chain_uid_family(label, &identity) }))',
            )
        ],
        SDK,
        "a_profile_from_its_kat_row_opens",
    ),
    (
        "the exact-32 check loosened",
        [
            (
                CFG,
                "    bs58::decode(s).into_vec().ok()?.try_into().ok()",
                "    let mut v = bs58::decode(s).into_vec().ok()?;\n    v.resize(32, 0);\n    v.try_into().ok()",
            )
        ],
        SDK,
        "malformed_identities_are_refused",
    ),
    (
        "the duplicate-word check removed",
        [
            (
                LIB,
                "if !words.insert(p.chain_uid.to_ascii_lowercase()) {",
                "if !words.insert(p.chain_uid.to_ascii_lowercase()) && false {",
            )
        ],
        SDK,
        "one_word_in_two_profiles_is_refused",
    ),
]

if __name__ == "__main__":
    main("t7a", MUTANTS, prefix="2026-12-02-chain-uid-derived")
