# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""user-profiles wave-2 review, the fix round (the gas rows B-1, B-2, B-3, C-1, X-1; B-5, E-1, F-8, EXTRA (l); C-2) and the
fix round of its re-review (rows `R2-*` and `*-open`, scratchpad review 2026-12-01): one mutant per behaviour fix, each killed
by its test:
python3 clients/scaas-sdk/runs/2026-11-30-user-profiles-w2fix-mutants.py check | run [name]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib  # noqa: E402

mutants_lib.PREFIX = "2026-11-30-user-profiles-"
mutants_lib.NOT_CODE = [
    ":!clients/scaas-sdk/runs/*-mutants.txt",
    ":!clients/scaas-sdk/runs/2026-11-27-user-profiles-summary.txt",
]

G = "clients/scaas-sdk/src/op/gas.rs"
AC = "clients/scaas-sdk/src/app_core.rs"
CF = "clients/scaas-sdk/src/config.rs"
NE = "clients/scaas-sdk/src/wallet/native_evm.rs"
SU = "clients/scaas-sdk/src/op/submit.rs"
PR = "clients/scaas-profile/src/profile.rs"
SE = "clients/pqchat-core/src/session.rs"
CARGO = "cd clients/scaas-sdk && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2"
ROWS = f"{CARGO} --features app-core --test app_core -- app_rows_follow_the_class_the_counts_and_the_verify_path"
APP = f"{CARGO} --features app-core --test app_core -- prepare_app_call_takes_the_rows_regular_bound"
PROF = (
    "cd clients/scaas-profile && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
    "--features test-hooks --test reseal -- platform_key_left_by_a_reseal_is_removed_at_open"
)
PQC = (
    "cd clients/pqchat-core && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
    "--test session -- chunks_sized_by_the_quote plain_rekey_is_the_parents_number_plus_one"
)


def lib(test):
    return f"{CARGO} --lib -- {test}"


MUTANTS = [
    (
        "B-1: the estimate's excess not added to the regular bound",
        [
            (
                G,
                "            regular: self.regular.saturating_add(more).min(est),\n",
                "            regular: self.regular,\n",
            )
        ],
        APP,
    ),
    (
        "B-1: a registry write's step keeps the table's regular bound",
        [
            (
                G,
                "            regular: self.regular.saturating_add(more).min(est),\n",
                "            regular: self.regular,\n",
            )
        ],
        lib("registry_write_estimate_above_the_rows_raises_the_regular_bound"),
    ),
    (
        "B-2: the second count (wraps) not added",
        [(G, "            (&b.per_item_also, op.count),\n", "")],
        lib("second_count_adds_its_part"),
    ),
    (
        "B-3: rows for a contract of no recorded class",
        [(AC, "        Ok(self.class.filter(|_| class != 0))\n", "        Ok(self.class)\n")],
        ROWS,
    ),
    (
        "C-1: a count above the measured ones refused, not the estimate",
        [(AC, "            Err(SdkError::GasCountUnknown) => Ok(None),\n", "")],
        ROWS,
    ),
    (
        "X-1: the chain's verify path ignored",
        [
            (
                G,
                "    let cache = (cached && scaas_ua::mldsa_cache::parts(signer) > 0).then_some(CACHE_PATH);\n",
                "    let cache = (false && cached).then_some(CACHE_PATH);\n",
            )
        ],
        ROWS,
    ),
    (
        "X-1: the chain profile's own rows held to the cached path too",
        [
            (
                G,
                "        let v = verify_row(r, signer, registry, cached && !std::ptr::eq(r, chain))?;\n",
                "        let v = verify_row(r, signer, registry, cached)?;\n",
            )
        ],
        f"{CARGO} --features pqz,pqz-set-n2304-kmax4096,app-core --test confidential_pqz -- stale_proof_is_not_terminal",
    ),
    (
        "B-5: a native send's quote not held to the caps at submit",
        [(NE, "                    q.quote.regular_gas,\n", "                    0,\n")],
        APP,
    ),
    (
        "E-1: Limits strings not checked",
        [(CF, "        if digits(&self.max_fee_per_gas) && digits(&self.max_cost) {\n", "        if true {\n")],
        f"{CARGO} --test config -- limits_are_digits_only",
    ),
    (
        "EXTRA (l): a refused self-relay keeps its nonce",
        # only the give-back removed: the block's EXTRA (i) line stays, so the nonce assertion is the one that fails
        [(SU, "            *f = n;\n            given.insert(row.op.clone());\n", "            given.insert(row.op.clone());\n")],
        lib("sim_refused_is_written_and_followed"),
    ),
    (
        "F-8: the open's failed retry silent",
        [(PR, "                opened.core.event(ProfileEvent::ProfileKeychainStale);\n", "")],
        PROF,
    ),
    (
        "C-2: the flat creation without its signer",
        [(SE, "                Some(&self.signer),\n", "                None,\n")],
        PQC,
    ),
]

PB = "clients/scaas-sdk/src/profile_binding.rs"
FA = "clients/scaas-sdk/ffi/src/api/user_profile.rs"
PT = "clients/scaas-sdk/src/pqchat_tree.rs"
PP = "clients/scaas-sdk/src/op/prepared.rs"
RS = "clients/scaas-profile/src/reseal.rs"
PY = (
    "cd clients/scaas-sdk/bindings/python && python3 -I test_fix_generated.py && bash ../lib.sh uniffi && "
    "../../../../scripts/capped python3 -I test_smoke.py"
)
DART = "cd clients/scaas-sdk/bindings/dart && bash ./run.sh"
RESEAL = (
    "cd clients/scaas-profile && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
    "--features test-hooks --test reseal -- platform_key_left_by_a_reseal_is_removed_at_open"
)
PQC_E2E = (
    "cd clients/pqchat-core && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
    "--features vectors,user-profile --test e2e -- --ignored --test-threads 1 e2e_two_instances_two_profiles"
)
MUTANTS += [
    (
        # C-3-open: the counter kept in the instance's memory, not the sealed store: a reopen starts it again at 0, and B
        # drops A's message for a counter used twice (the old row, `Ok(n)`, died of an overflow at A's first send)
        "C-3: the own chain's counter not persisted (a counter reused after a reopen)",
        [
            (
                "clients/pqchat-core/src/lib.rs",
                "    pub(crate) unwraps: AtomicU64,\n",
                "    pub(crate) unwraps: AtomicU64,\n    pub(crate) own_mem: crate::MemoryStore,\n",
            ),
            (
                "clients/pqchat-core/src/lib.rs",
                "            unwraps: AtomicU64::new(0),\n",
                "            unwraps: AtomicU64::new(0),\n            own_mem: crate::MemoryStore::new(),\n",
            ),
            (
                "clients/pqchat-core/src/chain_state.rs",
                "        let next = Items(&*self.store)\n            .update::<u64, _>(&own_key(epoch, device), |n| {\n",
                "        let next = Items(&self.own_mem)\n            .update::<u64, _>(&own_key(epoch, device), |n| {\n",
            ),
        ],
        PQC_E2E,
        "no message B read was dropped for its counter",
    ),
    (
        "EXTRA (i): the refusal's reason not kept",
        [
            (
                SU,
                "a send that was taken leaves none\n        row.refusal = refusal.map(|r| r.chars().take(state::REFUSAL_MAX).collect());\n",
                "a send that was taken leaves none\n        let _ = refusal;\n",
            )
        ],
        lib("sim_refused_is_written_and_followed"),
    ),
    (
        "F-1: UniFFI keychain error read as no item",
        [
            (
                PB,
                "            .get(name.into())\n            .map_err(|_| crate::user_profile::Error::VaultIo)\n",
                "            .get(name.into())\n            .or_else(|_| Ok(None))\n",
            )
        ],
        PY,
        "test_user_profiles_keychain",
    ),
    (
        "F-1: FRB keychain error read as no item",
        [
            (
                FA,
                "            (true, false) => Ok(None),\n            _ => Err(Error::VaultIo),\n",
                "            _ => Ok(None),\n",
            )
        ],
        DART,
        "a foreign keychain through FRB",
    ),
    (
        "B-6: tree plan limits ignore Limits::max_gas",
        [
            (
                PT,
                "            block: limits.max_gas.map_or(block.limit, |m| m.min(block.limit)),\n",
                "            block: block.limit,\n",
            )
        ],
        f"{CARGO} --features app-core,pqchat-records --test app_core -- tree_limits_take_the_app_limits",
    ),
    (
        "EXTRA (k): validUntil past on the SDK's clock, not the chain's",
        [(PP, "            if expires_at <= now ||", "            if expires_at <= sdk.now() ||")],
        lib("valid_until_is_held_to_the_sdk_clock"),
    ),
    (
        "A-2: a re-seal's failed delete silent",
        [(RS, "                core.event(ProfileEvent::ProfileKeychainStale);\n", "")],
        RESEAL,
    ),
    (
        "A-2: the event raised on a successful delete too",
        [
            (
                RS,
                "                .delete_if_there(&keychain_name(&info.id, \"unlock\"))\n                .is_err()\n",
                "                .delete_if_there(&keychain_name(&info.id, \"unlock\"))\n                .is_err()\n                || !info.id.is_empty()\n",
            )
        ],
        RESEAL,
    ),
]

LN = "clients/scaas-sdk/src/line.rs"
QU = "clients/scaas-sdk/src/op/quote.rs"
FO = "clients/scaas-sdk/src/op/follow.rs"
RG = "clients/scaas-sdk/src/account/register.rs"
UA = "clients/scaas-sdk/src/user_profile/apply.rs"
EX = "clients/scaas-profile/src/export.rs"
CL = "clients/scaas-cli/src/calls.rs"
TR = "clients/pqchat-core/src/tree.rs"
VA = "clients/pqvault-core/src/vault.rs"
ML = "clients/scaas-sdk/runs/mutants_lib.py"
GG = "clients/scaas-sdk/gas/generate.py"
FG = "smartcontracts/evm/test/pqchat/PqChatSdkGas.t.sol"
NONCE = lib("a_given_back_nonce_is_held_again_once_broadcast")
PATHS = lib("mldsa_verify_path_is_read_per_kind")
REG = lib("pq_registration_one_transaction_above_2_24")
CLI = "cd clients/scaas-cli && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 --test cli -- "
PQC_CHAIN = (
    "cd clients/pqchat-core && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 --test chain_tree "
    "-- --ignored --test-threads 1 chain_tree_session"
)
RE = "clients/scaas-rpc/src/error.rs"
PL = "clients/scaas-profile/src/lib.rs"
PQC_FAKE_TREE = (
    "cd clients/pqchat-core && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 --test session "
    "-- a_tree_creation_takes_the_rows_figure"
)
PQC_CHAIN_BOUND = PQC_CHAIN.replace("chain_tree_session", "chain_tree_bound")
MUTANTS += [
    (
        "R2-B-1: a broadcast resend does not hold its nonce",
        [(SU, "            *f = (*f).max(n.saturating_add(1));\n            given.remove(&row.op);\n", "            given.remove(&row.op);\n")],
        NONCE,
    ),
    (
        "R2-X-1: a sent row's refused resend gives its nonce back",
        [(SU, 'InFlight::SimRefused if row.state == "signed" && *f', "InFlight::SimRefused if *f")],
        NONCE,
    ),
    (
        "R2-B-1: a refused row resent after a later write took its nonce",
        [(SU, "                        if nonce_taken(&sdk, &row) {\n", "                        if false {\n")],
        NONCE,
    ),
    (
        "R2-B-2: no registry to read, not cached",
        [
            (
                LN,
                "    let Some(r) = registry.and_then(|r| r.parse::<Address>().ok()) else {\n        return true;\n",
                "    let Some(r) = registry.and_then(|r| r.parse::<Address>().ok()) else {\n        return false;\n",
            )
        ],
        PATHS,
    ),
    ("R2-X-3: only the first ML-DSA kind read", [(LN, "    for kind in ml {\n", "    for kind in ml.into_iter().take(1) {\n")], PATHS),
    (
        "R2-B-3: a verifierOf read that fails, not cached",
        [
            (
                LN,
                "        let Ok(v) = view(pool, r, verifierOfCall { kind }).await else {\n            return true;\n",
                "        let Ok(v) = view(pool, r, verifierOfCall { kind }).await else {\n            continue;\n",
            )
        ],
        PATHS,
    ),
    (
        "R2-B-3: a PRECOMPILE() read that fails, not cached",
        [(LN, "            .map_or(true, |p| p == Address::ZERO)\n", "            .map_or(false, |p| p == Address::ZERO)\n")],
        PATHS,
    ),
    (
        "R2-E-1: a refusal read as stored",
        [
            (
                FO,
                "                    r.chars()\n                        .filter(|c| scaas_rpc::error::shown_char(*c))\n                        .take(state::REFUSAL_MAX)\n",
                "                    r.chars()\n",
            )
        ],
        lib("a_refusal_is_cut_and_cleaned_on_read"),
    ),
    (
        "R2-E-1: an import keeps its refusal reasons",
        [(EX, '            f.retain(|(k, _)| k != "refusal");\n', "")],
        "cd clients/scaas-profile && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
        "--features test-hooks --test export -- import_drops_the_cursors",
    ),
    (
        "R2-E-2: a regular gas of 0 not read as the gas limit",
        [(QU, "    let regular = if regular == 0 { whole } else { regular };\n", "")],
        APP,
    ),
    (
        "R2-B-4: a registration's quote not held to half the block at submit",
        [(RG, "if write.registration.is_some() || write.held.as_ref().is_some_and(|h| h.reviewed) {", "if false {")],
        REG,
    ),
    (
        "R2-B-3: a registry write's quote not held to the caps at submit",
        [(RG, "                    block.limit,\n                )?;\n                // review R2-B-4", "                    block.limit,\n                ).ok();\n                // review R2-B-4")],
        REG,
    ),
    (
        "R2-B-3: a native send's gas above the block at submit",
        [(NE, "                    q.quote.gas_limit,\n                    block.limit,\n", "                    q.quote.gas_limit,\n                    u64::MAX,\n")],
        APP,
    ),
    (
        "R2-B-3: tree plan limits ignore Limits::max_regular_gas",
        [(PT, "            tx_regular: crate::op::quote::regular_cap(limits, &chain_profile),\n", "            tx_regular: chain_profile.tx_gas_cap,\n")],
        f"{CARGO} --features app-core,pqchat-records --test app_core -- tree_limits_take_the_app_limits",
    ),
    (
        "R2-B-3: an estimate above the rows keeps the rows' base",
        [(G, "                base: GasFrom::Estimate,\n                verify: self.from.verify,\n", "                base: self.from.base,\n                verify: self.from.verify,\n")],
        lib("with_estimate_adds_the_excess_to_the_regular_bound"),
    ),
    (
        "B-3-open: a tree creation reads the flat rows",
        [
            (
                TR,
                '            .review_unsigned(&at, "IPqChat.createSession", args.clone(), &r.payer)\n',
                '            .quote_unsigned(&at, "IPqChat.createSession", args.clone(), &r.payer, &r.me.key)\n',
            )
        ],
        PQC_CHAIN,
    ),
    # third re-review (scratchpad 2026-12-01-1022)
    (
        "R3-B-1: a refused row's resend refused without its given-back mark",
        [(SU, "            .contains(&row.op)\n        && sdk", "            .contains(&row.op)\n        || true\n        && sdk")],
        lib("a_refused_nonce_never_given_back_is_resent"),
    ),
    (
        "R3-B-1: a give-back not marked",
        [(SU, "            given.insert(row.op.clone());\n", "")],
        NONCE,
    ),
    (
        "R3-E-1: a refusal's format characters kept on read",
        [(FO, "                        .filter(|c| scaas_rpc::error::shown_char(*c))\n", "                        .filter(|c| !c.is_control())\n")],
        lib("a_refusal_is_cut_and_cleaned_on_read"),
    ),
    (
        "R3-E-1: an endpoint's format characters kept",
        [(RE, "        && !matches!(\n            c,\n", "        && matches!(\n            c,\n")],
        "cd clients/scaas-rpc && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 --lib endpoint_text_is_capped",
    ),
    (
        "R3-C-1: a tree resume without its kept figure",
        [(TR, "        let gas = gas.and_then(|v| serde_json::from_value::<pt::PqGas>(v).ok());\n",
          "        let gas = gas.and_then(|v| serde_json::from_value::<pt::PqGas>(v).ok()).filter(|_| false);\n")],
        PQC_FAKE_TREE,
    ),
    (
        "R3-C-1: the tree creation without its rows' figure (the fake)",
        [(TR, "                gas = pt::creation_gas(&g, &kind, keys, n_admins).ok();\n", "                gas = pt::creation_gas(&g, &kind, keys, n_admins).ok().filter(|_| false);\n")],
        PQC_FAKE_TREE,
    ),
    (
        "R3-C-1: a piece without its plan's figure (the fake)",
        [(TR, "        let prepared = if tx.gas == pt::PqGas::default() {\n", "        let prepared = if tx.gas == tx.gas {\n")],
        "cd clients/pqchat-core && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 --features vectors "
        "--test tree_scenarios -- a_piece_takes_its_plans_figure",
    ),
    (
        "R3-C-2: a failed read of a platform key counted as not there",
        [(PL, "        if matches!(\n            self.get(name).map(|v| v.map(zeroize::Zeroizing::new)),\n            Ok(None)\n        ) {\n",
          "        if !matches!(\n            self.get(name).map(|v| v.map(zeroize::Zeroizing::new)),\n            Ok(Some(_))\n        ) {\n")],
        PROF,
    ),
    (
        "R2-D-3-reopen: a keychain clean-up deletes an absent item",
        [(PL, "            return Ok(());\n        }\n        self.delete(name)\n", "        }\n        self.delete(name)\n")],
        "cd clients/scaas-profile && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
        "--features test-hooks --test reseal -- keychain_deletes_skip_an_absent_item",
    ),
    # the reds after the merge of dev (2026-12-01): pqchat-core chain_session on anvil 1.9.0 --enable-tx-gas-limit
    (
        "R4: fit never sends the record alone",
        [(SE, "        if best.is_none() && n > 0 && item != \"IPqChat.addWraps\" {\n",
          "        if false && best.is_none() && n > 0 && item != \"IPqChat.addWraps\" {\n")],
        "cd clients/pqchat-core && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j1 --test session "
        "-- chunks_sized_by_the_quote",
    ),
    (
        "R4: the review refused when the whole write does not fit",
        [(SE, "            Err(e) if e.code() == \"GasAboveTxCap\" => {\n", "            Err(e) if false && e.code() == \"GasAboveTxCap\" => {\n")],
        # review R4-C-1: on the fakes (FakeNet's quote refuses above its cap), not the anvil test CI does not run
        "cd clients/pqchat-core && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j1 --test session "
        "-- chunks_sized_by_the_quote",
    ),
    (
        "R4: the e2e's instance B keyed by account 1 on a node",
        [("clients/pqchat-core/tests/e2e.rs", "            account: u32::try_from(cfg[\"b_account\"].as_u64().unwrap()).unwrap(),\n",
          "            account: 1,\n")],
        "X2_TESTS=e2e_two_instances CAPPED_MEM=3G runs/2026-12-01-user-profiles-x2-nethermind.sh; "
        "r=$?; git checkout -- runs/2026-12-01-user-profiles-x2-nethermind-rows.txt; exit $r",
        "panicked at tests/e2e.rs",
    ),
    (
        "R4-E-1: the line and paragraph separators kept",
        [(RE, "                | '\\u{2028}'..='\\u{202e}'\n", "                | '\\u{202a}'..='\\u{202e}'\n")],
        "cd clients/scaas-rpc && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j1 --lib endpoint_text_is_capped",
    ),
    (
        "R4-E-1: the Arabic letter mark kept",
        [(RE, "                | '\\u{061c}'\n", "")],
        lib("a_refusal_is_cut_and_cleaned_on_read"),
    ),
    # owner 2026-12-01 (the tree-creation ruling, option (a)): the tree creation and its pieces quoted from the tree rows
    (
        "TC-a: a measured figure not used (the estimate, whole)",
        [(AC, "            (Some(m), _) => Some(m),\n", "            (Some(_), _) => None,\n")],
        APP,
    ),
    (
        "TC-a: a measured figure's regular bound the whole figure",
        [(G, "            whole: gas,\n            regular,\n            bytes: 0,\n            from: GasSources::both(GasFrom::App),\n", "            whole: gas,\n            regular: t,\n            bytes: 0,\n            from: GasSources::both(GasFrom::App),\n")],
        APP,
    ),
    (
        "TC-a: the tree creation without its rows' figure",
        [(TR, "                gas = pt::creation_gas(&g, &kind, keys, n_admins).ok();\n", "                gas = pt::creation_gas(&g, &kind, keys, n_admins).ok().filter(|_| false);\n")],
        PQC_CHAIN_BOUND,
    ),
    (
        "TC-a: a tree commit's pieces without the plan's figure",
        [(TR, "        let prepared = if tx.gas == pt::PqGas::default() {\n", "        let prepared = if tx.gas == tx.gas {\n")],
        PQC_CHAIN,
    ),
    (
        "B-3-open: review_app_call without the contract checks",
        [
            (
                AC,
                "        let (_, _, _, review) = call_review(&entry, &args, &contract)?;\n"
                "        let (chain_profile, _, pool) = crate::op::evm(&self.sdk, &chain)?;\n"
                "        self.refuse_contract(&chain_profile, &pool, &contract)\n            .await?;\n",
                "        let (_, _, _, review) = call_review(&entry, &args, &contract)?;\n",
            )
        ],
        ROWS,
    ),
    (
        "R2-C-1: the open deletes an item that is not there",
        [(PR, "kc.delete_if_there(&unlock).is_err()", "kc.delete(&unlock).is_err()")],
        PROF,
    ),
    (
        "E-1-open: a profile's cap compared before the app's limits are checked",
        [(UA, "    limits.check()?;\n", "")],
        f"{CARGO} --features user-profile --lib -- e1_app_limits_checked_before_a_cap_is_compared",
    ),
    (
        "R2-D-1: import-review seeds opens a profile",
        [(CL, '    "import-review seeds",\n', "")],
        CLI + "no_profile_commands_open_none",
    ),
    (
        "D-7: --signer not passed to the SDK",
        [(CL, "cx.app()?.prepare_app_call(chain, contract, entry, args, payer, signer)", "cx.app()?.prepare_app_call(chain, contract, entry, args, payer, None)")],
        # the test is built with the feature only (CI: cargo test --features dev-chain-profiles)
        CLI.replace("--test cli", "--features dev-chain-profiles --test cli") + "every_signing_command_asks_first",
    ),
    (
        "C-2-open: a rekey without its signer",
        [(SE, "                Some(&self.signer),\n", '                (self.item != "IPqChat.rekey").then_some(&self.signer),\n')],
        PQC,
    ),
    (
        "C-2-open: a confirmed vault record's call without its signer",
        [(VA, "                    Some(p.signer.clone()),\n", "                    None,\n")],
        "cd clients/pqvault-core && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
        "--test devices -- nothing_is_signed_before_the_confirm",
    ),
    (
        # both branches kept, so the closure's types infer as in the original (`|_| Ok(..)` alone does not compile)
        "D-3-open: a False confirm marker lifted as a confirm",
        [(PB, "            try_lift: |b| if b { Ok($t {}) } else { Err(SdkError::ConfirmationMissing.into()) },\n", "            try_lift: |b| if b || !b { Ok($t {}) } else { Err(SdkError::ConfirmationMissing.into()) },\n")],
        PY,
        "test_user_profiles",
    ),
    (
        "F-1-open: UniFFI keychain write error read as success",
        [
            (
                PB,
                "            .put(name.into(), bytes.to_vec())\n            .map_err(|_| crate::user_profile::Error::VaultIo)\n",
                "            .put(name.into(), bytes.to_vec())\n            .or(Ok(()))\n",
            )
        ],
        PY,
        "test_user_profiles_keychain",
    ),
    (
        "F-1-open: FRB keychain write error read as success",
        [
            (
                FA,
                "        let ok = dart_answer(&self.handle, (self.put)((name.into(), bytes.to_vec())))?;\n        ok.then_some(()).ok_or(Error::VaultIo)\n",
                "        let _ = dart_answer(&self.handle, (self.put)((name.into(), bytes.to_vec())))?;\n        Ok(())\n",
            )
        ],
        DART,
        "a foreign keychain through FRB",
    ),
    (
        "F-5-open: a Dart exception unwinds (no catch_unwind)",
        [
            (
                FA,
                "    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| h.block_on(f)))\n        .map_err(|_| Error::VaultIo)\n",
                "    Ok(h.block_on(f))\n",
            )
        ],
        DART,
        "the raw profilesNew",
    ),
    (
        "R2-D-4: an expected row's failure line is the first panic",
        [(ML, "    if want:\n        lines = text.splitlines()\n", "    if False:\n        lines = text.splitlines()\n")],
        "python3 -I clients/scaas-sdk/runs/test_mutants_lib.py",
    ),
    (
        "R2-D-4: a Rust panic's message line not read as the failing line",
        [(ML, "             or (i > 0 and \"panicked at\" in lines[i - 1])]\n", "             or False]\n")],
        "python3 -I clients/scaas-sdk/runs/test_mutants_lib.py",
    ),
    (
        "R2-F-2: the needles' base64 encoder wrong (another alphabet)",
        [
            (
                "clients/scaas-matrix/tests/e2e.rs",
                'const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";',
                'const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";',
            )
        ],
        "cd clients/scaas-matrix && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 --features testing "
        "--test e2e -- --ignored --test-threads 1 matrix_per_profile_against_synapse",
    ),
    (
        "R2-B-5: the intercept fitted without the points inside the grid",
        [(FG, "            if (gi[k] > a && gi[k] - a > b) b = gi[k] - a;\n", "")],
        "cd smartcontracts/evm && ../../scripts/capped forge test --match-path test/pqchat/PqChatSdkGas.t.sol "
        "--match-test test_sdkGas_pqchat",
    ),
    (
        "R3-B-2: the fit without the fresh diagonal past 32",
        [(FG, "        for (uint256 k; k < 7; ++k) {\n            uint256 a = (sm + sw) * inner[k];\n",
          "        for (uint256 k; k < 7; ++k) {\n            if (inner[k] > 32) continue;\n            uint256 a = (sm + sw) * inner[k];\n")],
        "cd smartcontracts/evm && ../../scripts/capped forge test --match-path test/pqchat/PqChatSdkGas.t.sol "
        "--match-test test_sdkGas_pqchat",
    ),
    (
        "R2-B-5: the generator does not check the regular line inside the grid",
        [(GG, "                if line < m[k]:\n                    raise SystemExit(f\"{kind} {entry}: the regular line {line} is below {k} {m[k]}\")\n    row[\"item_also\"]", "                pass\n    row[\"item_also\"]")],
        "python3 -I clients/scaas-sdk/gas/test_generate.py",
    ),
    (
        "R4-C-2: the derived rekey row's regular slope its whole (the estimate held whole)",
        [("clients/scaas-sdk/gas/reference", '        "regular": 129087,\n', '        "regular": 324927,\n')],
        lib("rekey_quote_takes_the_rows_regular_part"),
        "64 member keys",
    ),
]

if __name__ == "__main__":
    mutants_lib.main("w2fix", MUTANTS)
