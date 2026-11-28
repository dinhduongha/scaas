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
SDK = (
    "cd clients/scaas-sdk && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 --features "
    + SDK_F
    + " --test app_core "
)
# a script's own runner prints `FAIL <name>`; the record reads a TAP line
READS = "python3 -I clients/pqchat-core/runs/check_reads.py || (echo 'not ok - pqc-reads refused'; exit 1)"
DEPLOY = (
    "cd smartcontracts/evm && python3 -B -I script/test_deploy_pqchatstore.py local_rpc_refusals"
    " || (echo 'not ok - local_rpc_refusals'; exit 1)"
)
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
        [(CS, "            i.to_string() == chain_id\n", "            true\n")],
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
                "        if !self.info_of(ep)?.stores.contains(e) || !self.prefs(&sid).await?.confirmed.contains(e) {",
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
        [
            (
                CS,
                "        if !contract.eq_ignore_ascii_case(addr) {",
                "        if false && !contract.eq_ignore_ascii_case(addr) {",
            )
        ],
        STORES + "chainstore_address_pinned",
    ),
    (
        "E-1 (2), R-4: a storedCount above STORED_MAX taken",
        [(CS, "            .filter(|n| *n <= STORED_MAX)", "            .filter(|_| true)")],
        STORES + "stored_count_checked",
    ),
    (
        "E-1 (2), R-4: a storedCount below the kept position taken",
        [
            (
                CS,
                "        if n < offset {\n            return Err(PqChatError::StoreBehind);",
                "        if false {\n            return Err(PqChatError::StoreBehind);",
            )
        ],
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
        [(CS, "            self.app.chain_pair(&c.chain)?.0,", "            0,")],
        STORES + "read_position_per_chain",
    ),
    (
        "E-4: an RPC error while verifying dropped as a signature",
        [
            (
                MS,
                '            Err(e @ scaas_sdk::SdkError::Rpc(_)) if e.code() != "Revert" => return Err(e.into()),',
                "            Err(scaas_sdk::SdkError::Rpc(_)) => return Ok(Err(DropReason::Signature)),",
            )
        ],
        STORES + "verification_rpc_error_keeps_the_payload",
    ),
    (
        "E-4: the position advanced past the payload not checked",
        [
            (
                CS,
                "                                Items(&*self.store)\n                                    .update::<u64, _>(&key, |_| Ok(offset))\n                                    .await?;\n                                r.remaining = n - offset;",
                "                                Items(&*self.store)\n                                    .update::<u64, _>(&key, |_| Ok(offset + 1))\n                                    .await?;\n                                r.remaining = n - offset;",
            )
        ],
        STORES + "verification_rpc_error_keeps_the_payload",
    ),
    (
        "A-1: one chain store's failure aborts the open",
        [
            (
                CO,
                "                    Err(x) => skipped.push((i, x.code().to_string())),",
                "                    Err(x) => return Err(x),",
            )
        ],
        RECOVERY + "open_skips_an_unservable_chain_store",
    ),
    (
        "E-3: every open confirms the latest list",
        [(CO, "        if self.prefs(&s.session_id).await?.confirmed.is_empty() {", "        if true {")],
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
        [
            (
                CS,
                "            .find(|c| self.serves(c, chain_id, chain_uid))",
                "            .find(|c| c.chain_uid.eq_ignore_ascii_case(chain_uid))\n            .filter(|c| self.serves(c, chain_id, chain_uid))",
            )
        ],
        STORES + "store_entries_resolve_by_the_chain_pair",
    ),
    (
        "A-5: a test store warned by its chain_uid alone",
        [
            (
                ST,
                '                    self.serves(c, chain_id, chain_uid) && c.chain.ends_with("-testnet")',
                '                    c.chain_uid.eq_ignore_ascii_case(chain_uid) && c.chain.ends_with("-testnet")',
            )
        ],
        STORES + "store_entries_resolve_by_the_chain_pair",
    ),
    (
        "A-8: chain entries deduped by their spelling",
        [
            (
                SE,
                "                chain_uid.to_ascii_lowercase(),\n                contract.to_ascii_lowercase(),",
                "                chain_uid.clone(),\n                contract.clone(),",
            )
        ],
        STORES + "chain_entries_by_identity",
    ),
    (
        "D-7: a JSON number chainId refused",
        [
            (
                SE,
                "        Id::Number(n) => n.to_string(),",
                '        Id::Number(_) => return Err(serde::de::Error::custom("a number")),',
            )
        ],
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
        [
            (
                NT,
                "            .code_hash_app(chain.into(), contract.into(), true)",
                "            .code_hash_app(chain.into(), contract.into(), false)",
            )
        ],
        SIGNED + "agreed_reads_cover_the_control_plane_only",
    ),
    (
        "A-10: a code read outside net.rs (plain, never agreed)",
        [
            (
                CS,
                "        let code = self.net.code_hash(&c.chain, contract).await?;",
                "        let code = self.app.code_hash_app(c.chain.clone(), contract.into(), false).await?;",
            )
        ],
        READS,
    ),
    (
        "B-1: the code hash read at the head",
        [
            (
                AG,
                "        let choice = crate::op::final_block(&chain_profile);",
                "        let choice = scaas_rpc::pool::BlockChoice::Latest;",
            )
        ],
        SDK + "code_hash_app_is_a_trusted_code_read",
    ),
    (
        "B-2: code above 1 MiB hashed",
        [(AG, "(code.len() <= super::READ_MAX)", "(code.len() <= super::READ_MAX * 2)")],
        SDK + "code_hash_app_is_a_trusted_code_read",
    ),
    # ---- the re-check's fixes (fable-recheck.md, STATUS.md), each check's mutant
    (
        "R-8: a ChainConf whose chain_uid is not its profile's served",
        [(CS, "                && u.eq_ignore_ascii_case(&c.chain_uid)\n", "")],
        STORES + "store_entries_resolve_by_the_chain_pair",
    ),
    (
        "R-8: an entry's chain_uid not compared with the profile's",
        [(CS, "                && u.eq_ignore_ascii_case(chain_uid)\n", "")],
        STORES + "store_entries_resolve_by_the_chain_pair",
    ),
    (
        "R-9: chain_pair's chain_uid not the profile's",
        [(AG, "        Ok((id, c.chain_profile.chain_uid.to_ascii_lowercase()))", "        Ok((id, String::new()))")],
        SDK + "code_hash_app_is_a_trusted_code_read",
    ),
    (
        "R-1: the acceptance does not confirm the previewed list",
        [
            (
                CO,
                "            for e in &p.seen.clone() {",
                "            for e in &Vec::<crate::session::StoreEntry>::new() {",
            )
        ],
        RECOVERY + "accept_confirms_the_previewed_list",
    ),
    (
        "R-1: the preview keeps no list",
        [(CO, "        self.set_prefs(&s.session_id, |p| p.seen = info.stores.clone())\n            .await?;\n", "")],
        RECOVERY + "accept_confirms_the_previewed_list",
    ),
    (
        "R-10 (a): the first confirmation clears the spend consent",
        [
            (
                ST,
                "                    p.chain_spend &= !(later && s.on_chain());",
                "                    p.chain_spend &= !(s.on_chain() || later && false);",
            )
        ],
        RECOVERY + "first_open_keeps_the_spend_consent",
    ),
    (
        "R-2: membership checked only after the registry read",
        [
            (
                MS,
                "        if !ep.epoch.has_member(&r.sender.to_ascii_lowercase()) {\n            return Ok(Err(DropReason::Member));\n        }\n",
                "",
            )
        ],
        STORES + "a_failing_check_does_not_hold_the_store",
    ),
    (
        "R-2: a revert retried as a check that could not run",
        [
            (
                MS,
                '            Err(e @ scaas_sdk::SdkError::Rpc(_)) if e.code() != "Revert" => return Err(e.into()),',
                "            Err(e @ scaas_sdk::SdkError::Rpc(_)) => return Err(e.into()),",
            )
        ],
        STORES + "a_failing_check_does_not_hold_the_store",
    ),
    (
        "R-2: one more read held at a failing payload",
        [(CS, "                            if t < CHECK_TRIES {", "                            if t <= CHECK_TRIES {")],
        STORES + "a_failing_check_does_not_hold_the_store",
    ),
    (
        "R-3: a store behind not reported",
        [
            (
                CO,
                "                            behind.push((i, r.remaining));",
                "                            let _ = r.remaining;",
            )
        ],
        RECOVERY + "open_reports_a_store_behind_the_cap",
    ),
    (
        "R-5: a count below the position a forged store",
        [
            (
                CS,
                "        if n < offset {\n            return Err(PqChatError::StoreBehind);",
                "        if n < offset {\n            return Err(PqChatError::InstanceUnlisted);",
            )
        ],
        STORES + "stored_count_checked",
    ),
    (
        "R-5: a short page a forged store",
        [
            (
                CS,
                "                r.failed = Some(PqChatError::StoreBehind);",
                "                r.failed = Some(PqChatError::InstanceUnlisted);",
            )
        ],
        STORES + "stored_count_checked",
    ),
    (
        "R-7 (a): the pending replay drops a check that could not run",
        [
            (
                MS,
                "                if self.receive_checked(&ep, b).await.is_err() {",
                "                if { let _ = self.receive(&ep, b).await; false } {",
            )
        ],
        STORES + "a_kept_envelope_survives_an_rpc_failure",
    ),
    (
        "R-7 (b): a short page loses the shown count",
        [
            (
                CS,
                "                r.failed = Some(PqChatError::StoreBehind);\n                return Ok(r);",
                "                return Err(PqChatError::StoreBehind);",
            )
        ],
        RECOVERY + "open_keeps_the_shown_count_on_a_failure",
    ),
    (
        "R-7 (b): a failing page read loses the shown count",
        [
            (
                CS,
                "                Err(x) => {\n                    r.remaining = n - offset;\n                    r.failed = Some(x);\n                    return Ok(r);\n                }\n            };",
                "                Err(x) => return Err(x),\n            };",
            )
        ],
        RECOVERY + "open_keeps_the_shown_count_on_a_failure",
    ),
    (
        "R-10 (b): a page read at the end of the list",
        [
            (
                CS,
                "            if offset >= n {\n                break;",
                "            if offset > n {\n                break;",
            )
        ],
        STORES + "stored_range_pages_capped",
    ),
    (
        "R-10 (b): the position advanced per page, not per payload",
        [
            (
                CS,
                "                offset += 1;\n            }\n            Items(&*self.store)\n                .update::<u64, _>(&key, |_| Ok(offset))\n                .await?;",
                "            }\n            offset += page.len() as u64;\n            Items(&*self.store)\n                .update::<u64, _>(&key, |_| Ok(offset))\n                .await?;",
            )
        ],
        STORES + "verification_rpc_error_keeps_the_payload",
    ),
    (
        "C-2: an empty --rpc runs the fresh gate",
        [
            (
                DP,
                '            if len(argv) == 5 and (argv[3] != "--rpc" or not argv[4]):',
                '            if len(argv) == 5 and argv[3] != "--rpc":',
            )
        ],
        DEPLOY,
    ),
    (
        "C-3: a node without an account a traceback",
        [
            (
                DP,
                '        except f.BAD_ANSWER:\n            raise StoreError("CHATSTORE_SEND: the node answered no account',
                '        except ():\n            raise StoreError("CHATSTORE_SEND: the node answered no account',
            )
        ],
        DEPLOY,
    ),
    (
        "C-5: a rerun on a chain holding the store refused",
        [
            (
                DP,
                '            if url is None:\n                raise StoreError("CHATSTORE_SEND: a fresh chain',
                '            if True:\n                raise StoreError("CHATSTORE_SEND: a fresh chain',
            )
        ],
        CHAIN + "chain_chainstore_over_matrix_and_pqchatstore",
    ),
]

if __name__ == "__main__":
    L.main("chainstore", MUTANTS)
