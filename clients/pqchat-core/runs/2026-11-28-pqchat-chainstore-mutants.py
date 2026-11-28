# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The `chainstore` entry (owner 2026-11-28, CLI-PQC-02, branch pqchat-chainstore; its review's fixes on chainstore-fixes,
scratchpad/pqchat-chainstore-review-20261128-1331/STATUS.md): a mutant of each new check, the scaas-sdk plan's `mutants_lib`
with this crate's record:
  python3 clients/pqchat-core/runs/2026-11-28-pqchat-chainstore-mutants.py check | run [name...]
Each test command goes through scripts/capped, foreground (mutant_guard's deadline and restore)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

R = "clients/pqchat-core/runs"
L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-28-pqchat-"
L.RUNS = R
L.NOT_CODE = [f":!{R}/*-mutants.txt", f":!{R}/2026-11-17-pqchat-core-summary.txt"]

SE = "clients/pqchat-core/src/session.rs"
CO = "clients/pqchat-core/src/consent.rs"
MS = "clients/pqchat-core/src/message.rs"
NT = "clients/pqchat-core/src/net.rs"
AG = "clients/scaas-sdk/src/app_core/agreed.rs"
DP = "smartcontracts/evm/script/deploy_pqchatstore.py"
CS = "clients/pqchat-core/src/chain_store.rs"
ST = "clients/pqchat-core/src/stores.rs"
CD = "cd clients/pqchat-core && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
STORES = CD + "--test stores "
RECOVERY = CD + "--test recovery "
SIGNED = CD + "--test signed "
SDK_F = "vault,account,wallet,zether,pqz,pqz-set-n2304-kmax4096,dex,admin,classical-roots,app-core,pqchat-records"
SDK = ("cd clients/scaas-sdk && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 --features "
       + SDK_F + " --test app_core ")
# a script's own runner prints `FAIL <name>`; the record reads a TAP line
READS = "python3 -I clients/pqchat-core/runs/check_reads.py || (echo 'not ok - pqc-reads refused'; exit 1)"
DEPLOY = ("cd smartcontracts/evm && python3 -B -I script/test_deploy_pqchatstore.py local_rpc_refusals"
          " || (echo 'not ok - local_rpc_refusals'; exit 1)")
CHAIN = CD + "--test chain_chainstore -- --ignored --test-threads 1 "
REL = "smartcontracts/evm/release-data/PqChatStore.json"

MUTANTS = [
    # spec 2026-11-21 §5.5 (C4): the pinned runtime code hash
    (
        "the code hash check skipped",
        [(CS, "        if !code.eq_ignore_ascii_case(pin) {", "        if false && !code.eq_ignore_ascii_case(pin) {")],
        STORES + "chainstore_code_hash_pinned",
    ),
    (
        "a code hash other than the pin accepted",
        [
            (
                CS,
                "        if !code.eq_ignore_ascii_case(pin) {",
                "        if !code.eq_ignore_ascii_case(pin) && code.len() != pin.len() {",
            )
        ],
        STORES + "chainstore_code_hash_pinned",
    ),
    (
        "a pin that is not the build's accepted (the release data's hash)",
        [(REL, '"runtimeCodeHash": "0xb7c1', '"runtimeCodeHash": "0xb7c2')],
        CHAIN + "chain_chainstore_over_matrix_and_pqchatstore",
    ),
    (
        "implemented() leaves chainstore out again",
        [
            (
                SE,
                "        matches!(\n            self,\n            StoreEntry::Matrix { .. } | StoreEntry::Chain { .. } | StoreEntry::Chainstore { .. }\n        )",
                "        matches!(self, StoreEntry::Matrix { .. } | StoreEntry::Chain { .. })",
            )
        ],
        STORES + "chainstore_written_and_read",
    ),
    (
        "the identity read asks another interface id (a wrong selector)",
        [(CS, 'pub const IPQCHATSTORE_ID: &str = "0xf33ad180";', 'pub const IPQCHATSTORE_ID: &str = "0x95660a78";')],
        STORES + "chainstore_written_and_read",
    ),
    (
        "the identity check skipped",
        [
            (
                CS,
                "            true => self.is_chat_store(&c, &contract).await?,",
                "            true => true,",
            )
        ],
        STORES + "chainstore_identity_checked",
    ),
    (
        "the chain id of the entry not compared",
        [(CS, "                .is_ok_and(|i| i.to_string() == chain_id)", "                .is_ok()")],
        STORES + "chainstore_names_its_chain_id",
    ),
    (
        "chainstore gas spent without the consent",
        [
            (
                ST,
                "        if (post || targets.iter().any(|e| e.on_chain())) && !prefs.chain_spend {",
                "        if (post || targets.iter().any(|e| matches!(e, StoreEntry::Chain { .. }))) && !prefs.chain_spend {",
            )
        ],
        STORES + "chainstore_cost_unconfirmed",
    ),
    (
        "an unconfirmed store read",
        [
            (
                CS,
                "        if !self.info_of(ep)?.stores.contains(e) || !self.prefs(&sid)?.confirmed.contains(e) {",
                "        if !self.info_of(ep)?.stores.contains(e) {",
            )
        ],
        STORES + "chainstore_unconfirmed_neither_read_nor_written",
    ),
    (
        "the store written at another address than its own",
        [
            (
                CS,
                '            .prepare(&c.chain, &contract, "IPqChat.storeMessage", a, payer)',
                '            .prepare(&c.chain, &c.factory, "IPqChat.storeMessage", a, payer)',
            )
        ],
        STORES + "chainstore_written_and_read",
    ),
    # ---- the review's fixes (STATUS.md), each check's mutant
    (
        "E-1 (3): another address with the pinned code served",
        [(CS, "        if !contract.eq_ignore_ascii_case(addr) {", "        if false && !contract.eq_ignore_ascii_case(addr) {")],
        STORES + "chainstore_address_pinned",
    ),
    (
        "E-1 (2): any storedCount taken",
        [(CS, "            .filter(|n| (offset..=STORED_MAX).contains(n))", "            .filter(|_| true)")],
        STORES + "stored_count_checked",
    ),
    (
        "E-1 (2): a page short of the count taken",
        [(CS, "            if (page.len() as u64) < (n - offset).min(PAGE as u64) {", "            if false {")],
        STORES + "stored_count_checked",
    ),
    (
        "E-1 (1): pages per read not capped",
        [(CS, "        for _ in 0..READ_PAGES {", "        for _ in 0..READ_PAGES * 2 {")],
        STORES + "stored_range_pages_capped",
    ),
    (
        "A-3: the read position without the chain id",
        [(CS, "            self.app.chain_id(&c.chain)?,", "            0,")],
        STORES + "read_position_per_chain",
    ),
    (
        "E-4: an RPC error while verifying dropped as a signature",
        [(MS, "            Err(e @ scaas_sdk::SdkError::Rpc(_)) => return Err(e.into()),",
          "            Err(scaas_sdk::SdkError::Rpc(_)) => return Ok(Err(DropReason::Signature)),")],
        STORES + "verification_rpc_error_keeps_the_payload",
    ),
    (
        "E-4: the position advanced past the payload not checked",
        [(CS, "                            keep(offset)?;\n                            return Err(x);",
          "                            keep(offset + 1)?;\n                            return Err(x);")],
        STORES + "verification_rpc_error_keeps_the_payload",
    ),
    (
        "A-1: one chain store's failure aborts the open",
        [(CO, "                    Err(x) => skipped.push((i, x.code().to_string())),", "                    Err(x) => return Err(x),")],
        RECOVERY + "open_skips_an_unservable_chain_store",
    ),
    (
        "E-3: every open confirms the latest list",
        [(CO, "        if self.prefs(&s.session_id)?.confirmed.is_empty() {", "        if true {")],
        RECOVERY + "open_does_not_confirm_a_rekeyed_store",
    ),
    (
        "E-3: the spend consent kept after a rekey's chain store is confirmed",
        [(ST, "                    p.chain_spend &= !(later && s.on_chain());", "                    let _ = later;")],
        STORES + "rekey_by_a_member_adds_an_unconfirmed_store",
    ),
    # A-2's refusal (`env` above ENV_MAX for a chainstore) has no mutant: no envelope of this build reaches it (a sender holds a
    # KEM key, the largest such signature, mldsa87's, fits: tests/stores.rs chainstore_envelope_bound)
    (
        "A-4: an entry served by the first chain of its chain_uid",
        [(CS, "            .find(|c| self.serves(c, chain_id, chain_uid))",
          "            .find(|c| c.chain_uid.eq_ignore_ascii_case(chain_uid))\n            .filter(|c| self.serves(c, chain_id, chain_uid))")],
        STORES + "store_entries_resolve_by_the_chain_pair",
    ),
    (
        "A-5: a test store warned by its chain_uid alone",
        [(ST, "                    self.serves(c, chain_id, chain_uid) && c.chain.ends_with(\"-testnet\")",
          "                    c.chain_uid.eq_ignore_ascii_case(chain_uid) && c.chain.ends_with(\"-testnet\")")],
        STORES + "store_entries_resolve_by_the_chain_pair",
    ),
    (
        "A-8: chain entries deduped by their spelling",
        [(SE, "                chain_uid.to_ascii_lowercase(),\n                contract.to_ascii_lowercase(),",
          "                chain_uid.clone(),\n                contract.clone(),")],
        STORES + "chain_entries_by_identity",
    ),
    (
        "D-7: a JSON number chainId refused",
        [(SE, "        Id::Number(n) => n.to_string(),", "        Id::Number(_) => return Err(serde::de::Error::custom(\"a number\")),")],
        STORES + "chain_entries_by_identity",
    ),
    (
        "A-9 (d): the supportsInterface answer ignored",
        [(CS, '        Ok(at(&v, "0").as_bool() == Some(true))', "        Ok(true)")],
        STORES + "chainstore_identity_checked",
    ),
    (
        "A-6: the store's interface not agreed",
        [(NT, '    ["IPqChat.", "IPqChatTreeViews.", "PqChatStore."]', '    ["IPqChat.", "IPqChatTreeViews."]')],
        SIGNED + "agreed_reads_cover_the_control_plane_only",
    ),
    (
        "D-6: AgreedNet's code hash not agreed",
        [(NT, "            .code_hash_app(chain.into(), contract.into(), true)", "            .code_hash_app(chain.into(), contract.into(), false)")],
        SIGNED + "agreed_reads_cover_the_control_plane_only",
    ),
    (
        "A-10: a code read outside net.rs (plain, never agreed)",
        [(CS, "        let code = self.net.code_hash(&c.chain, contract).await?;",
          "        let code = self.app.code_hash_app(c.chain.clone(), contract.into(), false).await?;")],
        READS,
    ),
    (
        "B-1: the code hash read at the head",
        [(AG, "        let choice = crate::op::final_block(&profile);", "        let choice = scaas_rpc::pool::BlockChoice::Latest;")],
        SDK + "code_hash_app_is_a_trusted_code_read",
    ),
    (
        "B-2: code above 1 MiB hashed",
        [(AG, "(code.len() <= super::READ_MAX)", "(code.len() <= super::READ_MAX * 2)")],
        SDK + "code_hash_app_is_a_trusted_code_read",
    ),
    (
        "C-2: an empty --rpc runs the fresh gate",
        [(DP, '            if len(argv) == 5 and (argv[3] != "--rpc" or not argv[4]):', '            if len(argv) == 5 and argv[3] != "--rpc":')],
        DEPLOY,
    ),
    (
        "C-3: a node without an account a traceback",
        [(DP, "        except f.BAD_ANSWER:\n            raise StoreError(\"CHATSTORE_SEND: the node answered no account",
          "        except ():\n            raise StoreError(\"CHATSTORE_SEND: the node answered no account")],
        DEPLOY,
    ),
    (
        "C-5: a rerun on a chain holding the store refused",
        [(DP, "            if url is None:\n                raise StoreError(\"CHATSTORE_SEND: a fresh chain",
          "            if True:\n                raise StoreError(\"CHATSTORE_SEND: a fresh chain")],
        CHAIN + "chain_chainstore_over_matrix_and_pqchatstore",
    ),
]

if __name__ == "__main__":
    L.main("chainstore", MUTANTS)
