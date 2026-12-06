# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The L0+L1 review fix round's mutants of cx V-1 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory):
op 14's ctx carries PQP-29's linkHash = keccak256(abi.encode(link)) of the notes stage's LINK ciphertext."""

CKV = "clients/clientkeys/scripts/pqz-pool-vectors.mjs"
T_JS = "cd clients/clientkeys && node scripts/pqz-pool-vectors.mjs --check"

MUTANTS = [
    # a fixed test value again (the review's finding)
    (
        "rx-v1-fixed-linkhash",
        [(CKV, "linkHash: linkHash(x.linkU, x.linkV),", "linkHash: hex(fill(32, 0x1c)),")],
        T_JS,
        "typed.json differs",
    ),
    # abi.encode without the dynamic tuple's head offset (keccak256 of the tuple alone)
    (
        "rx-v1-no-tuple-offset",
        [(CKV, "keccak_256(Buffer.concat([word(0x20), word(0x40),", "keccak_256(Buffer.concat([word(0x40),")],
        T_JS,
        "typed.json differs",
    ),
]
