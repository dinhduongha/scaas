# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""chain-uid-derived T7b (plan 2026-12-02-chain-uid-derived): each mutant breaks one part of NET-ALL-22's non-EVM word for Sui,
Cosmos, Aptos or GRAM, in the SDK's check at Sdk::open, its family clients' wiring or scaas-rpc's Cosmos and GRAM identity
probes, and must fail its named test (runs/mutants_lib.py on scripts/mutant_guard.py: baseline first, every file restored byte
for byte, a target differing from HEAD refused). The review round's fixes (scratchpad review 2026-12-03, verify.md: T1-1, T2-1,
T2-2, T2-3) add the rows after the first thirteen. `run` appends EQUIVALENT (review T1-5) to the record:
python3 runs/2026-12-03-chain-uid-derived-t7b-mutants.py check | run [name ...]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main, run

PREFIX = "2026-12-03-chain-uid-derived"
# review T1-5: mutants that cannot be killed, with the reason; recorded, not run
EQUIVALENT = [
    "config.rs `fits`, Sui: `base58_32(genesis_checkpoint).is_some()` removed",
    "config.rs `fits`, Cosmos: `hex_32(genesis).is_some()` removed",
    "config.rs `fits`, GRAM: `base64_32(zero_state_root).is_some()` removed",
    "config.rs `fits`, GRAM: `base64_32(zero_state_file).is_some()` removed",
    "config.rs `fits`, T7a's decode arms (Solana and NEAR `base58_32(genesis)`, Algorand `base64_32(genesis)`) removed",
]
EQUIVALENT_WHY = (
    "equivalent: `family_word` decodes the same field with the same function at Sdk::open and refuses the same input with the"
    " same `Argument`, so no outcome changes; only `initial_height >= 1` and the family match are live in `fits` (killed above:"
    " `a Cosmos initial height of 0 accepted`; the family match by T7a's rows)"
)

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
    # ---- review round 2026-12-03 (verify.md)
    (
        "T1-1: the SDK hands height 1 to the Cosmos probe",
        [
            (
                LIB,
                """                    .with_genesis(
                        *initial_height,""",
                """                    .with_genesis(
                        1,""",
            )
        ],
        SDK_FAM,
        "cosmos_endpoint_of_another_first_block_is_dropped",
    ),
    (
        "T2-1: the pruned statement's `b > h` always true",
        [(COS, ".is_some_and(|b| b > h)", ".is_some_and(|_b| true)")],
        RPC,
        "an_unexplained_error_leaves_the_identity_unread",
    ),
    (
        "T2-1: the CometBFT list's head-below arm (Ok(false)) removed",
        [
            (
                COS,
                """            // the node's head is below the first block: not this chain (CLI-RPC-03)
            Err(FamilyError::Rpc { .. })
                if s["sync_info"]["latest_block_height"]
                    .as_str()
                    .and_then(|n| n.parse::<u64>().ok())
                    .is_some_and(|n| 0 < n && n < h) =>
            {
                Ok(false)
            }
""",
                "",
            )
        ],
        RPC,
        "a_cometbft_endpoint_whose_head_is_below_the_initial_height_is_dropped",
    ),
    (
        "T2-1: the REST list's head-below arm (Ok(false)) removed",
        [
            (
                COS,
                """            Ok((_, v)) if v["code"] == 3 && self.head(i, None).await.is_ok_and(|n| n < h) => {
                Ok(false)
            }
""",
                "",
            )
        ],
        RPC,
        "a_rest_gateway_whose_head_is_below_the_initial_height_is_dropped",
    ),
    (
        "T2-1: the CometBFT list's unread arm taken for the chain id (Ok(true))",
        [
            (
                COS,
                """            Err(FamilyError::Rpc { method, .. }) => Err(EndpointFailure::new(
                i,
                FailureKind::IdentityUnread,
                &format!("{method}: no block, and no statement that it is pruned"),
            )),""",
                "            Err(FamilyError::Rpc { .. }) => Ok(true),",
            )
        ],
        RPC,
        "an_unexplained_error_leaves_the_identity_unread",
    ),
    (
        "T2-1 / T2-3: the REST list's unread arm (a non-2xx answer, with or without code) taken for the chain id (Ok(true))",
        [
            (
                COS,
                """            Ok((s, _)) => Err(EndpointFailure::new(
                i,
                FailureKind::IdentityUnread,
                &format!("{path}: HTTP {s}"),
            )),""",
                "            Ok((_, _)) => Ok(true),",
            )
        ],
        RPC,
        "an_unexplained_error_leaves_the_identity_unread",
    ),
    (
        "T2-1: the REST pruned arm without `code` 2",
        [(COS, 'if v["code"] == 2 && pruned(&v["message"], h)', 'if pruned(&v["message"], h)')],
        RPC,
        "an_unexplained_error_leaves_the_identity_unread",
    ),
    (
        "T2-3: a Cosmos first-block hash not of 32 bytes taken for the chain id (Ok(true))",
        [
            (
                COS,
                """        _ => Err(EndpointFailure::new(
            i,
            FailureKind::AnswerMalformed,
            "a first block without a 32-byte hash",
        )),""",
                "        _ => Ok(true || i == 0),",
            )
        ],
        RPC,
        "an_unexplained_error_leaves_the_identity_unread",
    ),
    (
        "T2-2: the GRAM comparison of the root hash only (file hash never compared)",
        [(TON, "(true, Some(r), Some(f)) => Ok(Some(r == root && f == file)),", "(true, Some(r), Some(_)) => Ok(Some(r == root)),")],
        RPC,
        "a_ton_center_differing_in_one_zero_state_hash_is_dropped",
    ),
    (
        "T2-2: the GRAM comparison of the file hash only (root hash never compared)",
        [(TON, "(true, Some(r), Some(f)) => Ok(Some(r == root && f == file)),", "(true, Some(_), Some(f)) => Ok(Some(f == file)),")],
        RPC,
        "a_ton_center_differing_in_one_zero_state_hash_is_dropped",
    ),
    (
        "T2-2: the GRAM comparison of either hash (`||`)",
        [(TON, "(true, Some(r), Some(f)) => Ok(Some(r == root && f == file)),", "(true, Some(r), Some(f)) => Ok(Some(r == root || f == file)),")],
        RPC,
        "a_ton_center_differing_in_one_zero_state_hash_is_dropped",
    ),
    (
        "T2-3: a GRAM v2 status other than 404 taken for no v2 (Ok(None))",
        [(TON, "            Err(e) => return Err(unread(i, e)),", "            Err(_) => return Ok(None),")],
        RPC,
        "an_unread_zero_state_leaves_the_identity_unread",
    ),
    (
        "T2-3: a GRAM v2 answer without `ok` or a 32-byte init taken for no v2 (Ok(None))",
        [
            (
                TON,
                """            _ => Err(EndpointFailure::new(
                i,
                FailureKind::AnswerMalformed,
                "getMasterchainInfo without init's root and file hash",
            )),""",
                "            _ => Ok(None),",
            )
        ],
        RPC,
        "an_unread_zero_state_leaves_the_identity_unread",
    ),
]

if __name__ == "__main__":
    if sys.argv[1:2] == ["run"]:
        rc = run("t7b", MUTANTS, set(sys.argv[2:]) or None, PREFIX)
        if rc != 2:
            with Path(__file__).with_name(f"{PREFIX}-t7b-mutants.txt").open("a") as f:
                f.write("".join(f"{m} | {EQUIVALENT_WHY}\n" for m in EQUIVALENT))
        sys.exit(rc)
    main("t7b", MUTANTS, prefix=PREFIX)
