# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""user-profiles W1–W6 review round (task `rv`) mutants: each new check of a review row's fix, named by its STATUS id,
killed by its own named test, one at a time:
python3 clients/scaas-sdk/runs/2026-11-28-user-profiles-rv-mutants.py check | run [name]"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib  # noqa: E402

mutants_lib.PREFIX = "2026-11-28-user-profiles-"
mutants_lib.NOT_CODE = [
    ":!clients/scaas-sdk/runs/*-mutants.txt",
    ":!clients/scaas-sdk/runs/2026-11-27-user-profiles-summary.txt",
]

MTX = "clients/scaas-matrix/src/lib.rs"
MTX_TR = "clients/scaas-matrix/src/transport.rs"
CAP = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
MTX_PROF = "cd clients/scaas-matrix && " + CAP + "--features testing --test profile "
UA = "clients/ua-rs/src/wallet/store.rs"
UA_P = "clients/ua-rs/src/wallet/profile.rs"
UA_T = "cd clients/ua-rs && " + CAP + "--features app-core,user-profile,test-hooks,vectors "
SP = "clients/scaas-profile/src/"
SP_T = "cd clients/scaas-profile && " + CAP
SP_H = SP_T + "--features test-hooks "
CK_P = "clients/clientkeys/src/profile.js"
CK_T = "cd clients/clientkeys && ../../scripts/capped node --test "
PQC = "clients/pqchat-core/src/"
PQC_T = "cd clients/pqchat-core && " + CAP
PQC_H = PQC_T + "--features test-hooks "
MUTANTS = [
    # group 1, scaas-matrix (D-1 = F-6 = H-3, D-2, D-3, D-7 part 1)
    ("D-1: a transport call not holding the gate",
     [(MTX_TR, "        $s.0.client().map_err(|_| E)?.send($r).await.map_err(|_| E)\n",
       "        {\n            let c: matrix_sdk::Client = (*$s.0.client().map_err(|_| E)?).clone();\n"
       "            c.send($r).await.map_err(|_| E)\n        }\n")],
     MTX_PROF + "close_waits_for_a_call_in_flight"),
    ("D-1: close releases the lock before pause",
     [(MTX, "        drop(cipher);\n        if shut(client, &store_dir(&self.dir)).await {\n            lk(&self.inner.lock).take();\n        }\n",
       "        drop(cipher);\n        lk(&self.inner.lock).take();\n        shut(client, &store_dir(&self.dir)).await;\n")],
     MTX_PROF + "close_drops_the_client"),
    ("D-1: no pause at close",
     [(MTX, "    let _ = client.pause().await;\n    drop(client);\n", "    drop(client);\n")],
     MTX_PROF + "a_setup_task_past_its_bound_holds_no_store_file"),
    ("D-1: close not waiting for the store's files",
     [(MTX, "    drop(client);\n    settle(store).await\n}\n", "    drop(client);\n    let _ = store;\n    true\n}\n")],
     MTX_PROF + "close_leaves_no_store_file_in_use"),
    ("D-1: a refused restore returns before its probe store let go",
     [(MTX, "            Ok(x) => x,\n            Err(e) => {\n                settle(&store).await;\n                return Err(e);\n",
       "            Ok(x) => x,\n            Err(e) => {\n                return Err(e);\n")],
     MTX_PROF + "close_leaves_no_store_file_in_use"),
    ("D-3: close not waiting for the setup task",
     [(MTX, "    let _ = tokio::time::timeout(\n        E2EE_WAIT,\n        client.encryption().wait_for_e2ee_initialization_tasks(),\n    )\n    .await;\n", "")],
     MTX_PROF + "close_drops_the_client"),
    ("D-2: a failed login drops its wipe error",
     [(MTX, "                shut(client, &store).await;\n                remove_store(dir)?;\n                Err(e)\n",
       "                shut(client, &store).await;\n                let _ = remove_store(dir);\n                Err(e)\n")],
     MTX_PROF + "a_failed_login_reports_a_store_it_could_not_delete"),
    ("D-2: a failed login deletes the store before it is closed",
     [(MTX, "                shut(client, &store).await;\n                remove_store(dir)?;\n                Err(e)\n",
       "                remove_store(dir)?;\n                drop(client);\n                Err(e)\n")],
     MTX_PROF + "a_failed_login_reports_a_store_it_could_not_delete"),
    ("D-7: a store file beside the profile directory",
     [(MTX, "    let f = o\n        .open(dir.join(\"lock\"))\n",
       "    let _ = std::fs::write(dir.with_extension(\"shared\"), b\"x\");\n    let f = o\n        .open(dir.join(\"lock\"))\n")],
     MTX_PROF + "two_profiles_two_stores_no_shared_file"),
    # group 2a, ua-rs (A-1 = G-1, A-3)
    ("A-1: a forgotten import's slot still reads",
     [(UA, "    fn get(&self, s: Slot) -> Result<&[u8]> {\n        #[cfg(feature = \"wallet\")]\n        if self.revoked.contains(&s) {\n"
       "            return Err(Error::KeyRevoked);\n        }\n",
       "    fn get(&self, s: Slot) -> Result<&[u8]> {\n")],
     UA_T + "--test wallet_vault forget_import_revokes_a_handle_taken_before"),
    ("A-1: forget_import revokes nothing",
     [(UA, "            self.revoked.insert(s);\n", "")],
     UA_T + "--test wallet_vault forget_import_revokes_a_handle_taken_before"),
    ("A-3: a platform secret of any length",
     [(UA_P, "        if secret.len() != 32 || secret.iter().fold(0u8, |a, b| a | b) == 0 {\n",
       "        if secret.iter().fold(0u8, |a, b| a | b) == 0 {\n")],
     UA_T + "--test profile platform_rows"),
    # group 2a, scaas-profile
    ("A-6: put_if takes part pqchat",
     [(SP + "store.rs", "        if part == ProfilePart::PqChat || bytes.len() > MAX_BYTES || caller == u64::MAX {\n",
       "        if bytes.len() > MAX_BYTES || caller == u64::MAX {\n")],
     SP_T + "--test store raw_face_one_part_one_face"),
    ("A-6: delete takes part pqchat",
     [(SP + "store.rs", "    pub fn delete(&self, part: ProfilePart, name: &str) -> Result<(), Error> {\n"
       "        if part == ProfilePart::PqChat {\n            return Err(Error::Argument);\n        }\n",
       "    pub fn delete(&self, part: ProfilePart, name: &str) -> Result<(), Error> {\n")],
     SP_T + "--test store raw_face_one_part_one_face"),
    ("A-6: the raw face takes any part",
     [(SP + "store.rs", "        ProfilePart::PqChat => Ok(()),\n        _ => Err(Error::Argument),\n", "        _ => Ok(()),\n")],
     SP_T + "--test store raw_face_one_part_one_face"),
    ("A-6: a raw write over a tombstone",
     [(SP + "store.rs", "            if m.tombstones.contains_key(name) {\n                return Err(Error::VaultFormat);\n            }\n", "")],
     SP_T + "--test store raw_face_one_part_one_face"),
    ("F-3: a rolled-back raw item reads",
     [(SP + "store.rs", "            Some((_, _, true)) => Err(Error::ProfileRollback),\n", "")],
     SP_T + "--test store raw_old_item_put_back_fails_closed"),
    ("H-2: accept_rollback takes part pqchat",
     [(SP + "store.rs", "    pub fn accept_rollback(&self, part: ProfilePart, name: &str) -> Result<(), Error> {\n"
       "        if part == ProfilePart::PqChat {\n            return Err(Error::Argument);\n        }\n",
       "    pub fn accept_rollback(&self, part: ProfilePart, name: &str) -> Result<(), Error> {\n")],
     SP_T + "--test store raw_old_item_put_back_fails_closed"),
    ("A-9: put_raw without the write lock",
     [(SP + "store.rs", "        let _w = self.write_lock()?;\n        let g = self.cur();\n"
       "        let keys = g.keys.as_ref().ok_or(Error::ProfilePassphraseRequired)?;\n        self.put_sealed(",
       "        let g = self.cur();\n"
       "        let keys = g.keys.as_ref().ok_or(Error::ProfilePassphraseRequired)?;\n        self.put_sealed(")],
     SP_H + "--test store raw_writer_inside_another_waits_for_the_lock"),
    ("H-5: release without the store write lock",
     [(SP + "profile.rs", "        let _w = self.core.wait_lock();\n", "")],
     SP_H + "--test reseal lock_waits_for_a_reseal_in_flight"),
    ("A-2: hide sets hidden after the keychain delete",
     [(SP + "hidden.rs", "        o.set_hidden(true);\n        if let Some(kc) = &self.keychain {\n"
       "            kc.delete(&keychain_name(&info.id, \"unlock\"))?;\n        }\n        drop(w);\n",
       "        if let Some(kc) = &self.keychain {\n"
       "            kc.delete(&keychain_name(&info.id, \"unlock\"))?;\n        }\n        drop(w);\n        o.set_hidden(true);\n")],
     SP_H + "--test hidden hide_with_a_failing_keychain_delete_is_hidden"),
    ("A-5: disable_platform reads info before the lock",
     [(SP + "platform.rs", "        let core = self.core();\n        core.live()?;\n        self.died(crate::Step::PlatformLocking);\n"
       "        let w = core.write_lock()?;\n        // the name and the flag under the lock: a rename committed before it stays (review A-5)\n"
       "        let info = self.info();\n",
       "        let (core, info) = (self.core(), self.info());\n        core.live()?;\n"
       "        self.died(crate::Step::PlatformLocking);\n        let w = core.write_lock()?;\n")],
     SP_H + "--test hidden platform_after_a_rename_keeps_the_new_name"),
    ("A-9: enable_platform without the passphrase check",
     [(SP + "platform.rs", "        self.check_pass(&env, passphrase)?;\n", "        let _ = (&env, passphrase);\n")],
     SP_T + "--test profiles platform_enable_and_disable"),
    ("A-7: no removal of the unlock item at open",
     [(SP + "profile.rs", "            if env.platform.is_none() {\n                let _ = kc.delete(&keychain_name(&env.id, \"unlock\"));\n            }\n", "")],
     SP_H + "--test reseal platform_key_left_by_a_reseal_is_removed_at_open"),
    ("H-10: a trailing slash passes the symlink check",
     [(SP + "profile.rs", "    let root = &root.components().collect::<PathBuf>();\n", "")],
     SP_T + "--test profiles g12_root_modes_and_symlink"),
    ("H-11: matrix/ kept whatever it is",
     [(SP + "profile.rs", "            Ok(m) if m.is_dir() => Ok(MatrixStore { dir, key }),\n            _ => Err(Error::ProfileFormat),\n",
       "            _ => Ok(MatrixStore { dir, key }),\n")],
     SP_H + "--test profiles matrix_dir_planted_is_refused"),
    ("B-10: the import keeps the cursors",
     [(SP + "export.rs", "    if let Ordered::Object(f) = &mut v {\n        f.retain(|(k, _)| k != \"cursors\");\n    }\n", "")],
     SP_H + "--test export import_drops_the_cursors"),
    # group 2b, the platform wrap format (H-8 = G-2 = B-6, A-4 = G-4, A-3 clientkeys, the rename carry-over of A-5)
    ("H-8: an open not comparing the label's platform with the envelope's",
     [(SP + "profile.rs", "        || l.platform.as_deref() != env.platform.as_ref().map(|p| p.id.as_str())\n", "")],
     SP_H + "--test hidden platform_wrap_put_back_after_disable_is_refused"),
    ("H-8: an envelope write not naming its platform wrap in the label",
     [(SP + "hidden.rs", "        let platform = env.platform.as_ref().map(|p| p.id.as_str());\n"
       "        env.label = Some(seal_label(&keys, &env.id, env.rev, name, hidden, platform)?);\n",
       "        env.label = Some(seal_label(&keys, &env.id, env.rev, name, hidden, None)?);\n")],
     SP_H + "--test hidden platform_survives_a_rename_not_a_hide"),
    ("H-8: the wrap id outside the platform wrap's AD",
     [(UA_P, "    Ok([lp(WRAP_PLATFORM)?, wrap_id.to_vec(), public.to_vec()].concat())\n",
       "    Ok([lp(WRAP_PLATFORM)?, public.to_vec()].concat())\n")],
     UA_T + "--test profile platform_rows"),
    ("A-4: platform lengths not checked at parse",
     [(SP + "envelope.rs", "                        .is_none_or(|p| e.name.is_some() && p.ok())\n",
       "                        .is_none_or(|_| e.name.is_some())\n")],
     SP_H + "--test hidden platform_checked_at_parse"),
    ("A-4: a platform accepted on an envelope without a name",
     [(SP + "envelope.rs", "                        .is_none_or(|p| e.name.is_some() && p.ok())\n",
       "                        .is_none_or(|p| p.ok())\n")],
     SP_H + "--test hidden platform_checked_at_parse"),
    ("A-3: clientkeys kPlat without the length check",
     [(CK_P, "  if (secret.length !== 32 || secret.every((x) => x === 0)) throw new ProfileError(\"Argument\");\n",
       "  if (secret.every((x) => x === 0)) throw new ProfileError(\"Argument\");\n")],
     CK_T + "test/profile.test.js"),
    ("A-5 carry-over: rename takes the hidden flag before the lock",
     [(SP + "hidden.rs", "        if o.info().hidden != hidden {\n            return Err(Error::StoreConflict);\n        }\n", "")],
     SP_H + "--test hidden rename_after_a_hide_keeps_it_hidden"),
    # group C1, part `pqchat` bounded (C-1 = F-1, C-5 (b); controller 2026-11-28 call 3) and the show/hide carry-over of A-5
    ("C-1: a pruned name read",
     [(SP + "store.rs", "        if m.pruned_name(name) {\n            return Err(Error::Argument);\n        }\n", "")],
     SP_T + "--test store pruned_epochs_are_gone_and_refused"),
    ("C-1: a prune leaving its items listed",
     [(SP + "store.rs", "            for n in &gone {\n                m.items.remove(n);\n            }\n", "")],
     SP_T + "--test store pruned_epochs_are_gone_and_refused"),
    ("C-1: the watermark lowered by a later prune",
     [(SP + "store.rs", "        if m.pruned.get(session).is_some_and(|w| *w >= epoch) {\n            return Ok(());\n        }\n", "")],
     SP_T + "--test store pruned_epochs_are_gone_and_refused"),
    ("C-1: an epoch name out of its form written",
     [(SP + "store.rs", "        raw_part(part)?;\n        epoch_scope(name)?;\n", "        raw_part(part)?;\n")],
     SP_T + "--test store pruned_epochs_are_gone_and_refused"),
    ("C-1: the watermark dropped at a re-seal",
     [(SP + "store.rs", "                        pruned: m.pruned.clone(),\n", "")],
     SP_H + "--test reseal pruned_watermark_kept_at_reseal"),
    ("C-1: a raw delete not comparing its revision",
     [(SP + "store.rs", "            cur if cur.as_ref().map_or(0, |(rev, _, _)| *rev) != expected => {\n                Err(Error::StoreConflict)\n            }\n", "")],
     SP_T + "--test store raw_delete_leaves_no_tombstone"),
    ("C-1: no device bound before the store write",
     [(PQC + "message.rs", "        if new_device && devices.len() >= DEVICES_MAX {\n            return Err(DropReason::Devices);\n        }\n", "")],
     PQC_T + "--test message a_device_and_epoch_flood_stays_bounded"),
    ("C-1: a pruned epoch's record not dropped by name",
     [(PQC + "message.rs", "        if w.is_some_and(|w| ep.epoch.epoch <= w) {\n            return Err(DropReason::Pruned);\n        }\n", "")],
     PQC_T + "--test message a_device_and_epoch_flood_stays_bounded"),
    ("C-1: no prune when an epoch is put in use",
     [(PQC + "message.rs", "        if let Some(w) = ep.epoch.epoch.checked_sub(EPOCHS_KEPT) {\n            Items(&*self.store).prune(&sid, w).await?;\n        }\n", "")],
     PQC_T + "--test message a_device_and_epoch_flood_stays_bounded"),
    ("C-1: a full part as StoreIo",
     [(PQC + "profile_store.rs", "        Error::ProfilePartFull => StoreFault::ProfilePartFull,\n", "")],
     PQC_H + "--test profile_store a_full_part_is_profile_part_full"),
    ("C-5(b): a cleared draft kept as null",
     [(PQC + "topics.rs", "            None => items.delete(&key).await,\n",
       "            None => items.update::<Option<String>, _>(&key, |_| Ok(None)).await.map(drop),\n")],
     PQC_H + "--test profile_store a_cleared_draft_leaves_the_manifest"),
    ("A-5 carry-over: show reads the name before its lock",
     [(SP + "hidden.rs", "        let core = o.core();\n        self.died(crate::Step::Showing)?;\n",
       "        let (core, info) = (o.core(), o.info());\n        self.died(crate::Step::Showing)?;\n"),
      (SP + "hidden.rs", "        let info = o.info();\n        let (mut env, _) = read_envelope", "        let (mut env, _) = read_envelope")],
     SP_H + "--test hidden show_after_a_rename_keeps_the_new_name"),
    ("A-5 carry-over: hide not taking the name again under its lock",
     [(SP + "hidden.rs", "        if now.name != info.name || now.hidden {\n            return Err(Error::StoreConflict);\n        }\n", "")],
     SP_H + "--test hidden hide_after_a_rename_keeps_the_new_name"),
]

if __name__ == "__main__":
    mutants_lib.main("rv", MUTANTS)
