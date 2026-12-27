# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Codex P4-6 (PQP-0126): an imported view handle serves the chain it was imported for. One mutant per call that drops the check.
_FC = f"{UA}/src/facade/pqz_pool"
_CHAIN = ua_test("--features vectors --test pqz_pool_viewkey -- --exact an_imported_handle_keeps_its_chain")

TASKS["chain"] = [
    ("import-forgets-its-chain", [(f"{_FC}/slot.rs", "        let chain = Some(chain);\n", "        let chain = Some(chain).filter(|_| false);\n")], _CHAIN, "another chain: call 0 of tier 1"),
    ("issue-any-chain", [(f"{_FC}/request.rs", "        slot.of_chain(&t.chain_uid)?;\n", "")], _CHAIN, "another chain: call 0 of tier 1"),
    ("open-any-chain", [(f"{_FC}/delivery.rs", "        self.of_chain(&at.chain_uid)?;\n", "")], _CHAIN, "another chain: call 1 of tier 1"),
    ("memo-any-chain", [(f"{_FC}/delivery.rs", "        self.of_chain(chain_uid)?;\n", "")], _CHAIN, "another chain: call 2 of tier 2"),
    ("payout-seed-any-chain", [(f"{_FC}/prove.rs", "        self.of_chain(&t.chain_uid)?;\n", "")], _CHAIN, "another chain: call 3 of tier 2"),
    ("record-any-chain", [(f"{_FC}/read.rs", "            self.of_chain(chain_uid)?;\n        }\n        self.box_key(", "            let _ = chain_uid;\n        }\n        self.box_key(")], _CHAIN, "another chain: a record of tier 1"),
]
