# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The L0+L1 review fix round's mutants of cx V-1 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory):
op 14's ctx carries PQP-29's linkHash = keccak256(abi.encode(link)) of the notes stage's LINK ciphertext."""

CKV = "clients/clientkeys/scripts/pqz-pool-vectors.mjs"
# the Merkle hash plan's Task 6: the hash itself moved to src/pqz-pool.js poolLinkHash (over the packed fields)
CKS = "clients/clientkeys/src/pqz-pool.js"
T_JS = "cd clients/clientkeys && node scripts/pqz-pool-vectors.mjs --check"

MUTANTS = [
    # a fixed test value again (the review's finding)
    (
        "rx-v1-fixed-linkhash",
        [(CKV, "linkHash: linkHash(x.linkU, x.linkV, packBits),", "linkHash: hex(fill(32, 0x1c)),")],
        T_JS,
        "typed.json differs",
    ),
    # abi.encode without the dynamic tuple's head offset (keccak256 of the tuple alone)
    (
        "rx-v1-no-tuple-offset",
        [(CKS, 'abiEncode(["(bytes,bytes)"], [[u, v]])', 'abiEncode(["bytes", "bytes"], [u, v])')],
        T_JS,
        "typed.json differs",
    ),
]
