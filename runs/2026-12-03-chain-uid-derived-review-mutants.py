# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""chain-uid-derived code review 2026-12-03, the fix round's mutants (rows E-1, D-1 / F-1, A-4, A-1, A-2, A-5, B-2, C-1, C-3)
and the fix re-review's (R1-1, R1-2, R2-4): each breaks one fix and must fail its named check (runs/mutants_lib.py on
scripts/mutant_guard.py: baseline first, every file restored byte for byte, a target differing from HEAD refused):
  python3 runs/2026-12-03-chain-uid-derived-review-mutants.py check | run [name ...]
The record's test column is the command that kills the mutant. D-1's, F-1's and A-4's are each one line of the CI step
"script tests" (.github/workflows/ci.yml), so a mutant killed there is killed on CI. R1-1's is the anvil runner (a local
run, not on CI). C-1's and R2-4's mutants cannot fail by result (`Argument` either way): their tests fail when the call
has not returned in a minute, by their own words."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

EVM = "smartcontracts/evm/"
SET_CTX = "cd smartcontracts/evm && python3 -I script/pqz/test_set_ctx.py"
GENESIS = "cd smartcontracts/evm && python3 -I ../../pqz-core/nethermind/chain/genesis-hash.py --check"
KAT = "cd smartcontracts/evm && python3 -I ../vectors/chainuid/gen_chain_uid.py --check"
DEPLOYBOOK = "cd smartcontracts/evm && python3 script/test_deploybook.py"
ANVIL = "cd smartcontracts/evm && ../../scripts/capped bash runs/2026-12-03-chain-uid-derived-sets-anvil.sh"
CHANGES = "python3 -I .github/ci_changes.py"
SOLANA = (
    "cd clients/scaas-sdk && ../../scripts/capped cargo test --locked -j2 --features solana --test solana an_oversized"
)
NODE = (
    "cd scaas-node && ../scripts/capped cargo test --locked -j 2 --lib -- "
    "submit::tests::an_unpinned_evm_lane_is_checked_at_start"
)
BOOK = "cd smartcontracts/evm && ../../scripts/capped forge test --match-path test/governance/DeployBook.t.sol"
FACTORY = "cd smartcontracts/evm && ../../scripts/capped forge test --match-path test/v2/ChainNeutralFactory.t.sol"
VERIFIER = "cd scaas-pqz-verifier && ../scripts/capped cargo test --locked -j 2 --test service start_pins_block_0"
SDK = "cd clients/scaas-sdk && ../../scripts/capped cargo test --locked -j2 --test family_words"
PQZ_READ = "cd clients/ua-rs && ../../scripts/capped cargo test -j2 --test pqz_read r2_derives"
ZETHER_READ = "cd clients/zether-prover && ../../scripts/capped cargo test -j2 --test read_balance r2_derives"
MUTANTS = [
    (
        "E-1: start_with without check_resolved_pair",
        [
            (
                "scaas-node/src/submit.rs",
                "        crate::config::check_resolved_pair(&cfg.chain_key(), cfg.evm_chain_number, uid)?;\n",
                "",
            )
        ],
        NODE,
        "chain 7623: the lane started",
    ),
    (
        "D-1: set_ctx stores block 0",
        [
            (
                EVM + "script/pqz/e2e.py",
                "CTX[:] = [chain, bytes.fromhex(deploybook.chain_uid(block0, chain)[2:])]",
                "CTX[:] = [chain, bytes.fromhex(block0[2:])]",
            )
        ],
        SET_CTX,
        "AssertionError",
    ),
    (
        "F-1: genesis-hash.py's own formula takes the chain id little-endian",
        [
            (
                "pqz-core/nethermind/chain/genesis-hash.py",
                '_bytes(genesis) + int(chain_id).to_bytes(32, "big")',
                '_bytes(genesis) + int(chain_id).to_bytes(32, "little")',
            )
        ],
        GENESIS,
        "AssertionError: chainUid",
    ),
    (
        "A-4: chain_uid.json differs from its generator (a row's name)",
        [("smartcontracts/vectors/chainuid/chain_uid.json", '"name": "zero-genesis"', '"name": "zero-genesiz"')],
        KAT,
        "gen_chain_uid.py --check: FAIL",
    ),
    (
        "A-1: set_prev never raises",
        [
            (
                EVM + "script/deploybook.py",
                "    if w == block0.lower():\n        raise BookError(",
                "    if False:\n        raise BookError(",
            )
        ],
        DEPLOYBOOK,
        "d.set_prev",
    ),
    (
        "R1-1: deploy.sh without the previous-book check before the broadcast",
        [
            (
                "smartcontracts/scripts/deploy.sh",
                '[ -z "$DS" ] || [ ! -f "$JP" ] || python3 -I',
                '[ -z "$DS" ] || true || python3 -I',
            )
        ],
        ANVIL,
        "old FAIL",
    ),
    (
        "R1-1: the check reads the book only, not the .prev the merge reads",
        [("smartcontracts/scripts/deploy.sh", '        [ -f "$J" ] || JP="$J.prev"\n', "")],
        ANVIL,
        "prev FAIL",
    ),
    (
        "R1-2: contract-evm starts on genesis-hash.py only",
        [
            (
                ".github/ci_changes.py",
                '"pqz-core/nethermind/chain/", "scripts/size_gate.py"',
                '"pqz-core/nethermind/chain/genesis-hash.py", "scripts/size_gate.py"',
            )
        ],
        CHANGES,
        "AssertionError: eth.py",
    ),
    (
        "A-2: the raw-pin text dropped from the CHAIN_UID refusal",
        [(EVM + "script/DeployBook.sol", "            given != block0,\n", "            true,\n")],
        BOOK,
        "test_chainUidDerived",
    ),
    (
        "A-5: the CHAIN_UID comparison dropped",
        [
            (
                EVM + "script/DeployBook.sol",
                "if (given == bytes32(0) || given == u) return u;",
                "if (given == bytes32(0) || given == u || block0 != bytes32(0)) return u;",
            )
        ],
        BOOK,
        "test_chainUidDerived",
    ),
    (
        "A-5: checkChain always reads blockhash(0)",
        [
            (
                EVM + "src/factory/OpenFactoryLib.sol",
                "bytes32 g = block.number <= 256 ? blockhash(0) : _history(0);",
                "bytes32 g = blockhash(0);",
            )
        ],
        FACTORY,
        "test_configureChain_genesisByHistory",
    ),
    (
        "B-2: connect_pinned prints the bare endpoint failure",
        [
            (
                "scaas-pqz-verifier/src/chain.rs",
                "ChainError::Rpc(pool.failure_text(&e))",
                "ChainError::Rpc(e.to_string())",
            )
        ],
        VERIFIER,
        "start_pins_block_0",
    ),
    (
        "C-1: base58_32 without its length guard",
        [
            (
                "clients/scaas-sdk/src/config.rs",
                "    if !is_base58_key(s) {\n        return None;\n    }\n    bs58::decode(s)",
                "    bs58::decode(s)",
            )
        ],
        SDK,
        "an identity decoded before its length",
    ),
    (
        "R2-4: the Solana key decode without its length guard",
        [
            (
                "clients/scaas-sdk/src/wallet/families/solana.rs",
                "    crate::config::base58_32(s)\n",
                "    bs58::decode(s).into_vec().ok()?.try_into().ok()\n",
            )
        ],
        SOLANA,
        "an address decoded before its length",
    ),
    (
        "C-3: pqz-read's R2 compares the raw block 0",
        [("clients/ua-rs/src/bin/pqz-read.rs", "let want = scaas_ua::chain_uid(&g, a.chain_id);", "let want = g;")],
        PQZ_READ,
        "r2_derives_the_word_from_block_zero",
    ),
    (
        "C-3: zether-read-balance's R2 compares the raw block 0",
        [
            (
                "clients/zether-prover/src/bin/zether-read-balance.rs",
                "let want = zether_prover::zether::chain_uid(&g, id);",
                "let want = g;",
            )
        ],
        ZETHER_READ,
        "r2_derives_the_word_from_block_zero",
    ),
]

if __name__ == "__main__":
    main("review", MUTANTS, prefix="2026-12-03-chain-uid-derived")
