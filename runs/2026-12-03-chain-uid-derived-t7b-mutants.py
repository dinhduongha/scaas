# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""chain-uid-derived T7b (plan 2026-12-02-chain-uid-derived): each mutant breaks one part of NET-ALL-22's non-EVM word for Sui,
Cosmos, Aptos or GRAM, in the SDK's check at Sdk::open, its family clients' wiring or scaas-rpc's Cosmos and GRAM identity
probes, and must fail its named test (runs/mutants_lib.py on scripts/mutant_guard.py: baseline first, every file restored byte
for byte, a target differing from HEAD refused):
python3 runs/2026-12-03-chain-uid-derived-t7b-mutants.py check | run [name ...]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

CFG = "clients/scaas-sdk/src/config.rs"
LIB = "clients/scaas-sdk/src/lib.rs"
COS = "clients/scaas-rpc/src/cosmos.rs"
TON = "clients/scaas-rpc/src/ton.rs"
SDK = "cd clients/scaas-sdk && ../../scripts/capped cargo test --locked -j2 --test family_words"
SDK_FAM = "cd clients/scaas-sdk && ../../scripts/capped cargo test --locked -j2 --features sui,cosmos,ton --test sui --test cosmos --test ton"
RPC = "cd clients/scaas-rpc && ../../scripts/capped cargo test --locked -j2 --features cosmos,ton --test cosmos --test ton"
MUTANTS = [
    (
        "a GRAM profile without its params accepted",
        [
            (
                CFG,
                "        (Family::Evm, _) => return Ok(None),",
                "        (Family::Evm | Family::Ton, _) => return Ok(None),",
            )
        ],
        SDK,
        "the_t7b_old_shapes_are_refused",
    ),
    (
        "Aptos's chain id as 32 bytes",
        [(CFG, '("aptos", vec![*chain_id])', '("aptos", { let mut v = vec![0u8; 31]; v.push(*chain_id); v })')],
        SDK,
        "a_t7b_profile_from_its_kat_row_opens",
    ),
    (
        "GRAM's file hash before its root hash",
        [(CFG, '("ton", [root, file].concat())', '("ton", [file, root].concat())')],
        SDK,
        "a_t7b_profile_from_its_kat_row_opens",
    ),
    (
        "a Cosmos initial height of 0 accepted",
        [(CFG, "                    && *initial_height >= 1", "                    && *initial_height < u64::MAX")],
        SDK,
        "a_cosmos_initial_height_of_0_is_refused",
    ),
    (
        "the exact-32 hex check loosened (the first 64 digits of a longer text)",
        [(CFG, "    if s.len() != 64 || !s.bytes()", "    if s.len() < 64 || !s.bytes()")],
        SDK,
        "t7b_malformed_identities_are_refused",
    ),
    (
        "the Sui client pinned to chain_uid in base58 (the old shape)",
        [
            (
                LIB,
                "                    Some(genesis_checkpoint),",
                "                    Some(bs58::encode(text::unhex(&p.chain_uid.to_ascii_lowercase())?).into_string().as_str()).filter(|_| !genesis_checkpoint.is_empty()),",
            )
        ],
        SDK_FAM,
        "sui_",
    ),
    (
        "the Cosmos client named by no first block",
        [
            (
                LIB,
                """                    .with_genesis(
                        *initial_height,
                        config::hex_32(genesis).ok_or(SdkError::Argument)?,
                    ),""",
                "                    ,",
            )
        ],
        SDK_FAM,
        "cosmos_endpoint_of_another_first_block_is_dropped",
    ),
    (
        "the GRAM client named by no zero state",
        [(LIB, ".with_zero_state(id(zero_state_root)?, id(zero_state_file)?)", "")],
        SDK_FAM,
        "ton_endpoint_of_another_zero_state_is_dropped",
    ),
    (
        "the CometBFT list's first-block comparison removed",
        [
            (
                COS,
                """                let got = b["block_id"]["hash"].as_str().and_then(unhex);
                first_block(i, got, &want)""",
                """                let _ = (b, want);
                Ok(true)""",
            )
        ],
        RPC,
        "a_cometbft_endpoint_of_another_first_block_is_dropped",
    ),
    (
        "the REST list's first-block comparison removed",
        [
            (
                COS,
                """                    .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok());
                first_block(i, got, &want)""",
                """                    .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok());
                let _ = (got, want);
                Ok(true)""",
            )
        ],
        RPC,
        "a_rest_gateway_of_another_first_block_is_dropped",
    ),
    (
        "the CometBFT probe reads height 1",
        [(COS, 'self.comet(i, &format!("block?height={h}"))', 'self.comet(i, &format!("block?height={}", h - h + 1))')],
        RPC,
        "a_cometbft_endpoint_of_another_first_block_is_dropped",
    ),
    (
        "the REST probe reads height 1",
        [
            (
                COS,
                'let path = format!("/cosmos/base/tendermint/v1beta1/blocks/{h}");',
                'let path = format!("/cosmos/base/tendermint/v1beta1/blocks/{}", h - h + 1);',
            )
        ],
        RPC,
        "a_rest_gateway_of_another_first_block_is_dropped",
    ),
    (
        "the GRAM zero-state comparison removed",
        [
            (
                TON,
                "(true, Some(r), Some(f)) => Ok(Some(r == root && f == file)),",
                "(true, Some(_), Some(_)) => Ok(Some(true || root == file)),",
            )
        ],
        RPC,
        "a_ton_center_of_another_zero_state_is_dropped",
    ),
]

if __name__ == "__main__":
    main("t7b", MUTANTS, prefix="2026-12-03-chain-uid-derived")
