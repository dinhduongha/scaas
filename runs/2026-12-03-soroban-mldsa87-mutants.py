# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Soroban `mldsa87` (0x0134) round's mutants (owner 2026-12-03, ARCH-POS-18): the registry's -87 arm, kind gate, member
kinds, PQ weight, KEM holder, keyHash group and key length, and the node's `chain_kind`. Chunks keep each foreground run short:
python3 runs/2026-12-03-soroban-mldsa87-mutants.py check | run <a|b|c|d|e>  (each chunk writes its own -<chunk>-mutants.txt)"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib as L

PREFIX = "2026-12-03-soroban-mldsa87"
V = "smartcontracts/soroban/contracts/ua-registry/src/verify.rs"
R = "smartcontracts/soroban/contracts/ua-registry/src/lib.rs"
N = "scaas-node/src/adapters/soroban.rs"
TR = (
    "cd smartcontracts/soroban && ../../scripts/capped cargo test -j 2 -p scaas-ua-registry -- "
    "mldsa87 key_data_invalid_rows_refused key_hash_unique msig_member_unknown_refused"
)
TN = "cd scaas-node && ../scripts/capped cargo test -j 2 --lib chain_kind"
CHUNKS = {
    "a": [
        (
            "verify: the -87 arm verifies as -65 (host fn and lengths)",
            [
                (V, "let pk: BytesN<2592>", "let pk: BytesN<1952>"),
                (V, "let s: BytesN<4627>", "let s: BytesN<3309>"),
                (V, ".ml_dsa_87_verify(", ".ml_dsa_65_verify("),
            ],
            TR,
            "kind_mldsa87_vectors_verify",
        ),
        (
            "register: the kind gate left closed for 0x0134",
            [(R, "        MLDSA65,\n        MLDSA87,\n    ]", "        MLDSA65,\n    ]")],
            TR,
            "register_mldsa87_chain",
        ),
    ],
    "b": [
        (
            "pq_eligible: 0x0134 not PQ weight",
            [(R, "if !(0x0130..=0x0135).contains(&kind) {", "if !(0x0130..=0x0133).contains(&kind) {")],
            TR,
            "msig_mldsa87_member",
        ),
        (
            "kem_holder: MLDSA87 dropped",
            [(R, "matches!(kind, MLDSA44 | MLDSA65 | FNDSA512 | MLDSA87)", "matches!(kind, MLDSA44 | MLDSA65 | FNDSA512)")],
            TR,
            "register_mldsa87_chain",
        ),
    ],
    "c": [
        (
            "check_key_data: the 2,592 B length check removed",
            [(R, "MLDSA87 => d.len() == 2592,", "MLDSA87 => true,")],
            TR,
            "key_data_invalid_rows_refused",
        ),
        (
            "layout_member_ok: 0x0134 not a member kind",
            [(R, "0x0130..=0x0134 => !in_native_space(id),", "0x0130..=0x0133 => !in_native_space(id),")],
            TR,
            "msig_mldsa87_member",
        ),
        (
            "key_hash: mldsa87 under the mldsa65 group",
            [(R, "MLDSA87 => (GROUP_MLDSA87, d.clone()),", "MLDSA87 => (GROUP_MLDSA65, d.clone()),")],
            TR,
            "mldsa87",
        ),
    ],
    "e": [
        (
            "pq_eligible: 0x0135 not PQ weight (review A-3)",
            [(R, "if !(0x0130..=0x0135).contains(&kind) {", "if !(0x0130..=0x0134).contains(&kind) {")],
            "cd smartcontracts/soroban && ../../scripts/capped cargo test -j 2 -p scaas-ua-registry -- pq_eligible_range_is_evm_range",
            "pq_eligible_range_is_evm_range",
        ),
    ],
    "d": [
        (
            "node chain_kind: 0x0134 dropped",
            [(N, "0x0100 | 0x0101 | 0x0102 | 0x0108 | MSIG | 0x0130 | 0x0131 | 0x0134\n", "0x0100 | 0x0101 | 0x0102 | 0x0108 | MSIG | 0x0130 | 0x0131\n")],
            TN,
            "chain_kind_is_the_registry_gate",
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
    print("modes: check | run <a|b|c|d|e>")
    sys.exit(2)
