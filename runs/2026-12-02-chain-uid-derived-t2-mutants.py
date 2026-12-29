# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""chain-uid-derived T2 (plan 2026-12-02-chain-uid-derived): each mutant breaks one part of `configureChain`'s genesis check
(`OpenFactoryLib.checkChain`, where the owner's size lever of 2026-12-02 moved it) and must fail the factory tests
(runs/mutants_lib.py on scripts/mutant_guard.py: baseline first, every file restored byte for byte, a target differing
from HEAD refused): python3 runs/2026-12-02-chain-uid-derived-t2-mutants.py check | run [name ...]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

LIB = "smartcontracts/evm/src/factory/OpenFactoryLib.sol"
CMD = (
    "cd smartcontracts/evm && PATH=$HOME/.foundry/bin:$PATH ../../scripts/capped forge test "
    "--match-path 'test/v2/{ChainNeutral,ChainNeutralFactory}.t.sol'"
)
CMP = "if (want != chainUid_) revert IOpenFactory.ChainUidNotGenesis(chainUid_, want);"
DER = "bytes32 want = ChainUid.derive(g, block.chainid);"
MUTANTS = [
    ("compare with the raw genesis", [(LIB, CMP, CMP.replace("want != chainUid_", "g != chainUid_"))], CMD, "genesis"),
    ("block.chainid replaced by 0", [(LIB, DER, "bytes32 want = ChainUid.derive(g, 0);")], CMD, "genesis"),
    (
        "the g != 0 guard dropped",
        [(LIB, "if (g != bytes32(0)) {", "if (true) {")],
        CMD,
        "ChainUidNotGenesis(0x24e43dcb",  # the fixed word of a chain with no answer refused (EnvKit, setUp)
    ),
    (
        "want from EIP-2935 only",
        [(LIB, "bytes32 g = block.number <= 256 ? blockhash(0) : _history(0);", "bytes32 g = _history(0);")],
        CMD,
        "genesisProvableByBlockhash",
    ),
    (
        "the error's second argument the raw genesis",
        [(LIB, CMP, CMP.replace("(chainUid_, want)", "(chainUid_, g)"))],
        CMD,
        "genesis",
    ),
]

if __name__ == "__main__":
    main("t2", MUTANTS, prefix="2026-12-02-chain-uid-derived")
