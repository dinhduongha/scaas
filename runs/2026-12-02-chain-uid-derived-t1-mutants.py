# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""chain-uid-derived T1 (plan 2026-12-02-chain-uid-derived): each mutant breaks one part of a chain_uid helper (or a
reader's row count) and must fail that language's KAT reader of smartcontracts/vectors/chainuid/chain_uid.json
(runs/mutants_lib.py on scripts/mutant_guard.py: baseline first, every file restored byte for byte, a target differing
from HEAD refused): python3 runs/2026-12-02-chain-uid-derived-t1-mutants.py check | run [name ...]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

SOL = "smartcontracts/evm/src/common/ChainUid.sol"
SOLT = "smartcontracts/evm/test/common/ChainUidKat.t.sol"
PY = "smartcontracts/evm/script/deploybook.py"
PYT = "smartcontracts/evm/script/test_deploybook.py"
RS = "clients/ua-rs/src/lib.rs"
RST = "clients/ua-rs/tests/chain_uid.rs"
FORGE = "cd smartcontracts/evm && PATH=$HOME/.foundry/bin:$PATH ../../scripts/capped forge test --match-path test/common/ChainUidKat.t.sol"
PYC = "cd smartcontracts/evm && python3 -I script/test_deploybook.py"
CARGO = "cd clients/ua-rs && ../../scripts/capped cargo test --test chain_uid"
S = 'abi.encodePacked("scaas.chain-uid.v1", genesisHash, chainId)'
P = 'keccak256(CHAIN_UID_TAG + g + chain_id.to_bytes(32, "big"))'
R = 'keccak(&[b"scaas.chain-uid.v1", genesis, chain_id_be])'
W = "id[24..].copy_from_slice(&chain_id.to_be_bytes());"


def sol(name, new):
    return (f"sol: {name}", [(SOL, S, new)], FORGE, "test_chainUidKat")


def py(name, old, new):
    return (f"py: {name}", [(PY, old, new)], PYC, "test_chain_uid_kat")


def rs(name, old, new, f=RS):
    return (f"rs: {name}", [(f, old, new)], CARGO, "chain_uid_kat")


MUTANTS = [
    sol("tag dropped", "abi.encodePacked(genesisHash, chainId)"),
    sol("tag v2", 'abi.encodePacked("scaas.chain-uid.v2", genesisHash, chainId)'),
    sol("genesis and chain id swapped", 'abi.encodePacked("scaas.chain-uid.v1", chainId, genesisHash)'),
    sol("chain id uint64 (8 bytes)", 'abi.encodePacked("scaas.chain-uid.v1", genesisHash, uint64(chainId))'),
    sol("chain id low 32 bits", 'abi.encodePacked("scaas.chain-uid.v1", genesisHash, uint256(uint32(chainId)))'),
    sol("chain id low 64 bits", 'abi.encodePacked("scaas.chain-uid.v1", genesisHash, uint256(uint64(chainId)))'),
    sol("abi.encode", 'abi.encode("scaas.chain-uid.v1", genesisHash, chainId)'),
    (
        "sol: reader row filter",
        [(SOLT, 'vm.keyExistsJson(j, _at("rows", pos));', 'vm.keyExistsJson(j, _at("rows", pos)) && pos < 15;')],
        FORGE,
        "positive",
    ),
    py("tag dropped", P, 'keccak256(g + chain_id.to_bytes(32, "big"))'),
    py("tag v2", 'CHAIN_UID_TAG = b"scaas.chain-uid.v1"', 'CHAIN_UID_TAG = b"scaas.chain-uid.v2"'),
    py("genesis and chain id swapped", P, 'keccak256(CHAIN_UID_TAG + chain_id.to_bytes(32, "big") + g)'),
    py("chain id 8 bytes", P, 'keccak256(CHAIN_UID_TAG + g + chain_id.to_bytes(8, "big"))'),
    py("chain id low 32 bits", P, 'keccak256(CHAIN_UID_TAG + g + (chain_id & 0xFFFFFFFF).to_bytes(32, "big"))'),
    py("chain id low 64 bits", P, 'keccak256(CHAIN_UID_TAG + g + (chain_id & (2**64 - 1)).to_bytes(32, "big"))'),
    py(
        "sha3_256 for Keccak",
        P,
        '__import__("hashlib").sha3_256(CHAIN_UID_TAG + g + chain_id.to_bytes(32, "big")).digest()',
    ),
    (
        "py: reader row filter",
        [(PYT, '    for r in kat["rows"]:\n', '    for r in kat["rows"][1:]:\n')],
        PYC,
        "test_chain_uid_kat",
    ),
    rs("tag dropped", R, "keccak(&[genesis, chain_id_be])"),
    rs("tag v2", R, 'keccak(&[b"scaas.chain-uid.v2", genesis, chain_id_be])'),
    rs("genesis and chain id swapped", R, 'keccak(&[b"scaas.chain-uid.v1", chain_id_be, genesis])'),
    rs("raw: chain id 8 bytes", R, 'keccak(&[b"scaas.chain-uid.v1", genesis, &chain_id_be[24..]])'),
    rs(
        "raw: chain id low 32 bits",
        R,
        'keccak(&[b"scaas.chain-uid.v1", genesis, &[0u8; 28], &chain_id_be[28..]])',
    ),
    rs(
        "raw: chain id low 64 bits",
        R,
        'keccak(&[b"scaas.chain-uid.v1", genesis, &[0u8; 24], &chain_id_be[24..]])',
    ),
    rs(
        "Sha3_256 for Keccak256",
        R,
        '{ use sha3::Digest as _; let mut h = sha3::Sha3_256::new(); h.update(b"scaas.chain-uid.v1"); '
        "h.update(genesis); h.update(chain_id_be); h.finalize().into() }",
    ),
    rs("wrapper little-endian", W, "id[24..].copy_from_slice(&chain_id.to_le_bytes());"),
    rs(
        "wrapper sign-extending",
        "let mut id = [0u8; 32];\n    id[24..].copy_from_slice(&chain_id",
        "let mut id = [if (chain_id as i64) < 0 { 0xffu8 } else { 0 }; 32];\n    id[24..].copy_from_slice(&chain_id",
    ),
    rs("wrapper low 32 bits", W, "id[24..].copy_from_slice(&(chain_id as u32 as u64).to_be_bytes());"),
    rs(
        "reader row filter",
        'for r in kat["rows"].as_array().unwrap() {',
        'for r in kat["rows"].as_array().unwrap().iter().skip(1) {',
        RST,
    ),
]

if __name__ == "__main__":
    main("t1", MUTANTS, prefix="2026-12-02-chain-uid-derived")
