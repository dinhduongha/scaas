# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""chain-uid-derived T5 (plan 2026-12-02-chain-uid-derived): each mutant breaks one part of the reference readers' R2
(`pqz-read`, `zether-read-balance`: the configured chain_uid is the word derived from block 0 and the chain id, NET-ALL-22)
and must fail its reader's tests (runs/mutants_lib.py on scripts/mutant_guard.py: baseline first, every file restored byte
for byte, a target differing from HEAD refused): python3 runs/2026-12-02-chain-uid-derived-t5-mutants.py check | run [name ...]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

PQ = "clients/ua-rs/src/bin/pqz-read.rs"
ZB = "clients/zether-prover/src/bin/zether-read-balance.rs"
ZS = "clients/zether-prover/src/zether.rs"
ANVIL = "ANVIL=$HOME/.foundry/bin/anvil "
PQ_CMD = (
    "cd clients/ua-rs && " + ANVIL + "../../scripts/capped cargo test --test pqz_read -- --include-ignored "
    "reading_layer_against_anvil"
)
ZB_CMD = (
    "cd clients/zether-prover && " + ANVIL + "../../scripts/capped cargo test --features hazmat --test read_balance "
    "-- --include-ignored rpc_reading_layer_against_anvil"
)
ZS_CMD = "cd clients/zether-prover && ../../scripts/capped cargo test --test chain_uid"
MUTANTS = [
    ("pqz-read compares the raw block 0", [(PQ, "if want != a.chain_uid {", "if g != a.chain_uid {")], PQ_CMD, "R2"),
    (
        "pqz-read derives with chain id 0",
        [(PQ, "scaas_ua::chain_uid(&g, a.chain_id)", "scaas_ua::chain_uid(&g, 0)")],
        PQ_CMD,
        "R2",
    ),
    (
        "zether-read-balance compares the raw block 0",
        [(ZB, "if want[..] != chain_uid[..] {", "if g[..] != chain_uid[..] {")],
        ZB_CMD,
        "R2",
    ),
    (
        "zether-read-balance derives with chain id 0",
        [(ZB, "zether_prover::zether::chain_uid(&g, id)", "zether_prover::zether::chain_uid(&g, 0)")],
        ZB_CMD,
        "R2",
    ),
    (
        "zether-prover's derivation with Sha3_256",
        [
            (
                ZS,
                "use sha3::{Digest, Keccak256};\n    Keccak256::new()",
                "use sha3::{Digest, Sha3_256};\n    Sha3_256::new()",
            )
        ],
        ZS_CMD,
        "chain_uid",
    ),
]

if __name__ == "__main__":
    main("t5", MUTANTS, prefix="2026-12-02-chain-uid-derived")
