# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""chain-uid-derived T4 (plan 2026-12-02-chain-uid-derived): each mutant breaks one part of chain_uid as the word derived from
block 0 and the chain id (NET-ALL-22) in scaas-rpc's EvmPool or in the node's NET-ALL-25 checks, and must fail its named test
(runs/mutants_lib.py on scripts/mutant_guard.py: baseline first, every file restored byte for byte, a target differing from
HEAD refused): python3 runs/2026-12-02-chain-uid-derived-t4-mutants.py check | run [name ...]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

EVM = "clients/scaas-rpc/src/evm.rs"
CFG = "scaas-node/src/config.rs"
RPC = "cd clients/scaas-rpc && ../../scripts/capped cargo test --locked --all-features --test evm_fakes"
NODE = (
    "cd scaas-node && ../scripts/capped cargo test --locked --lib -- config:: "
    "adapters::evm::tests::an_unpinned_profile_is_checked_at_lane_start"
)
WANT = "let (want, word) = match self.pinned_uid.or(self.uid.get().copied()) {\n            Some(u) => (u, true),"
MUTANTS = [
    (
        "same_chain compares the raw block 0 on the pinned branch",
        [
            (
                EVM,
                WANT,
                (
                    "let (want, word) = match self.pinned_uid.map(|u| (u, false)).or(self.uid.get().map(|u| (*u, true))) {\n"
                    "            Some(u) => u,"
                ),
            )
        ],
        RPC,
        "chain_uid_is_derived_from_block_zero_and_a_raw_pin_is_refused",
    ),
    (
        "same_chain compares the raw block 0 on the kept-word branch",
        [
            (
                EVM,
                WANT,
                (
                    "let (want, word) = match self.pinned_uid.map(|u| (u, true)).or(self.uid.get().map(|u| (*u, false))) {\n"
                    "            Some(u) => u,"
                ),
            )
        ],
        RPC,
        "an_unpinned_pool_keeps_an_endpoint_of_the_same_block_zero",
    ),
    (
        "uid derives with chain id 0",
        [(EVM, "B256::from(scaas_ua::chain_uid(&g.0, self.number))", "B256::from(scaas_ua::chain_uid(&g.0, 0))")],
        RPC,
        "chain_uid_is_derived_from_block_zero_and_a_raw_pin_is_refused",
    ),
    (
        "uid returns the raw block 0 when unpinned",
        [(EVM, "(None, Some(g)) => self.derive(g),", "(None, Some(g)) => g,")],
        RPC,
        "no pin: the derived word",
    ),
    (
        "same_chain's third source derived on one side only",
        [(EVM, "Ok(Some(b)) => Ok(b.header.hash == want),", "Ok(Some(b)) => Ok(self.derive(b.header.hash) == want),")],
        RPC,
        # its first call unwraps endpoint 1's answer (endpoint 1 dropped: the unwrap panics before the assertion's text)
        "an_unpinned_pool_keeps_an_endpoint_of_the_same_block_zero",
    ),
    (
        "check_private compares the raw genesis",
        [
            (
                CFG,
                ".find(|(i, g, _)| *i != id && B256::from(scaas_ua::chain_uid(&g.0, id)) == uid)",
                ".find(|(i, g, _)| *i != id && *g == uid)",
            )
        ],
        NODE,
        "chain_pair_and_private_genesis_at_start",
    ),
    (
        "check_private compares keys",
        [
            (
                CFG,
                ".find(|(i, g, _)| *i != id && B256::from(scaas_ua::chain_uid(&g.0, id)) == uid)",
                ".find(|(_, g, p)| p.as_str() != key && B256::from(scaas_ua::chain_uid(&g.0, id)) == uid)",
            )
        ],
        NODE,
        "chain_pair_and_private_genesis_at_start",
    ),
    (
        "private_rows reads chainUid",
        [
            (
                CFG,
                '.context("chain-uids.json: a chainId")?;\n            let g: B256 = r["genesisHash"]',
                '.context("chain-uids.json: a chainId")?;\n            let g: B256 = r["chainUid"]',
            )
        ],
        NODE,
        "chain_pair_and_private_genesis_at_start",
    ),
    (
        "check_resolved_pair without the private check",
        [
            (
                CFG,
                "    check_private(&private_rows(CHAIN_UIDS)?, key, id, uid)?;\n    let mut m = RESOLVED_PAIRS",
                "    let mut m = RESOLVED_PAIRS",
            )
        ],
        NODE,
        "resolved_pairs_at_lane_start",
    ),
    (
        "check_chain_pairs keyed on the old pair",
        [
            (
                CFG,
                "if let Some(k) = words.insert(uid, key.clone()) {",
                "if let Some(k) = words.insert((c.evm_chain_number, uid), key.clone()) {",
            )
        ],
        NODE,
        "chain_pair_and_private_genesis_at_start",
    ),
    (
        "CHAIN_UID_RAW check dropped",
        [
            (
                CFG,
                "if let Some((g, k)) = raw.iter().find(|(g, _)| *g == uid) {",
                "if let Some((g, k)) = raw.iter().find(|(g, _)| *g == uid && false) {",
            )
        ],
        NODE,
        "chain_pair_and_private_genesis_at_start",
    ),
]

if __name__ == "__main__":
    main("t4", MUTANTS, prefix="2026-12-02-chain-uid-derived")
