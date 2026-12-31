# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The second fixer's rows of the code review of 2026-12-26: S3-1 to S3-3, S-10, S-11, R4-01, R4-02, R5-09, R5-20, R6-16, S2-01, S2-02; F3-3, F3-4, F3-6, F3-9 of its second look.
_PD = "clients/scaas-sdk/src/op/pool_door.rs"
_PS = "clients/scaas-sdk/src/op/state.rs"
_PU = "clients/scaas-sdk/src/op/submit.rs"
_PW = "clients/scaas-sdk/src/confidential/pool_withdraw.rs"
_PR = "clients/scaas-sdk/src/confidential/zether_tax_read.rs"
_PZ = "clients/scaas-sdk/src/confidential/zether_tax.rs"
_PT = "clients/scaas-sdk/src/confidential/pool_tax.rs"
_PQ = "clients/scaas-sdk/src/confidential/pqz_tax.rs"
_PY = "clients/scaas-sdk/src/confidential/tax_read.rs"
_POD = "--lib op::tests::pool_door_tests::status_asks_the_gateways_that_got_the_job"
_PHELD = "--lib op::tests::a_held_copy_is_written_over_an_unmoved_row_alone"
_PSELF = "--lib confidential::pool_withdraw::tests::self_relay_"
_PB = "--lib confidential::zether_tax::tests::"
_PN = "clients/scaas-sdk/src/op/row.rs"
_PW1 = "--lib op::row::tests::a_refusal_is_recognised_whole"
_PLOG = "--lib confidential::pool_notes::tests::a_log_line_holds_no_hidden_value"
_PP = "--lib confidential::pool_tax::tests::pay::"
_POWN = "--lib op::tests::another_own_transaction_is_not_the_sent_one"
_PC = "    if (&row.payer, row.tx_nonce) != (&payer, nonce) {\n"
_PG = "        let without = r.posted.is_empty() || *job == Job::Unknown;"
TASKS["P"] = [
    ("status-asks-its-door", [(_PD, "    for source in &row.posted {", "    for source in row.posted.iter().chain(row.door.iter().filter(|_| row.posted.is_empty())) {")], sdk_test(_PSELF + "only_on_the_confirmed_link", POOL), "never got the job"),
    ("posted-is-not-written", [(_PD, "        if !super::state::put(sdk, row).await? {", "        row.posted.clear();\n        if !super::state::put(sdk, row).await? {")], sdk_test(_POD, POOL)),
    ("a-copy-forgets-the-posted", [(_PS, "        self.posted.extend(new);", "        self.posted.extend(new.take(0));")], sdk_test(_POD, POOL), "a stale copy"),
    ("a-held-copy-forgets-the-posted", [(_PS, "        now.filter(|now| read.unmoved(now))?.become_copy(row);", "        *now.filter(|now| read.unmoved(now))? = row.clone();")], sdk_test(_PHELD, POOL), "a stale held copy"),
    ("never-posted-is-held", [(_PW, "let without = r.posted.is_empty() || *job == Job::Unknown;", "let without = *job == Job::Unknown;")], sdk_test(_PSELF + "holds_its_gateway", POOL), "refused before it was sent"),
    ("no-such-job-is-held", [(_PW, "let without = r.posted.is_empty() || *job == Job::Unknown;", "let without = r.posted.is_empty();")], sdk_test(_PSELF + "holds_its_gateway", POOL), "its gateway has no such job"),
    ("a-held-job-is-free", [(_PW, "let without = r.posted.is_empty() || *job == Job::Unknown;", "let without = true;")], sdk_test(_PSELF + "holds_its_gateway", POOL), "its gateway holds it"),
    ("a-sent-one-is-free", [(_PW, "self.settled.contains(&r.op) && (moved", "(moved")], sdk_test(_PSELF + "holds_its_gateway", POOL), "sent"),
    ("a-sent-payment-is-free", [(_PW, "self.settled.contains(&r.op) && (moved", "(moved")], sdk_test(_PP + "taxpay_refused_self_relay_is_built_again", POOL), "sent"),
    ("a-later-refusal-frees-a-sent-one", [(_PS, "        tried.is_empty() || read.is_some_and(past)\n", '        self.detail == "SimRefused" || tried.is_empty() || read.is_some_and(past)\n')], sdk_test(_PSELF + "holds_its_gateway", POOL), "sent before"),
    ("a-failed-transaction-holds", [(_PS, "        tried.is_empty() || read.is_some_and(past)\n", '        tried.is_empty() || (self.detail != "TxFinalFailed" && read.is_some_and(past))\n')], sdk_test(_PSELF + "holds_its_gateway", POOL), "final and failed"),
    ("a-first-own-transaction-reads-as-sent", [(_PU, _PC, "    if row.tx_nonce.is_some() && (&row.payer, row.tx_nonce) != (&payer, nonce) {\n")], sdk_test(_PSELF + "holds_its_gateway", POOL), "the first one's nonce is free"),
    ("a-bare-revert-reads", [(_PR, "                r.refusal.clone().filter(|why| changed(why, r, b))\n", "                let bare = (r.state == \"reverted\").then(String::new);\n                r.refusal.clone().filter(|why| changed(why, r, b)).or(bare)\n")], sdk_test(_PB + "ztax_bare_revert_reads_nothing", POOL), "a bare revert"),
    ("a-bare-revert-reads-from-a-note", [(_PR, "                r.refusal.clone().filter(|why| changed(why, r, b))\n", "                let bare = (r.state == \"reverted\").then(String::new);\n                r.refusal.clone().filter(|why| changed(why, r, b)).or(bare)\n")], sdk_test(_PP + "zpool_tax_bare_revert_reads_nothing", POOL), "a bare revert"),
    ("a-bare-revert-reads-on-pqz", [(_PQ, "                && changed(row)\n", "                && (row.state == \"reverted\" || changed(row))\n")], sdk_test("--test confidential_tax tax_bare_revert_reads_nothing", POOL)),
    ("the-paid-seller-alone-is-checked", [(_PR, "let batch = |u: &W| assigned.iter().any(|(s, a)| s == u || a == u);", "let batch = |u: &W| paid.contains(u);")], sdk_test(_PB + "ztax_batch_refused_hides_the_payee", POOL), "keyless"),
    ("another-sellers-mismatch-is-named", [(_PR, "let named = |p: &PartyKept| paid.contains(&p.ua) && !p.key.is_empty();", "let named = |p: &PartyKept| !p.key.is_empty();")], sdk_test(_PB + "ztax_batch_refused_hides_the_payee", POOL), "another's key: true, 3 paid"),
    ("nodes-are-compared-on-the-paid-alone", [(_PR, "    Ok(Raw::Answer(\n        Box::new(kept),\n        (shared, list, assigned, second),\n    ))\n}\n\nimpl Kept", "    let _ = kept.cut(ask, &assigned);\n    Ok(Raw::Answer(\n        Box::new(kept),\n        (shared, list, assigned, second),\n    ))\n}\n\nimpl Kept"), (_PR, "    let kept = Kept {\n        chain", "    let mut kept = Kept {\n        chain")], sdk_test(_PB + "ztax_batch_agreed_whole", POOL), "differ"),
    ("pqz-batch-is-kept-whole", [(_PY, "    kept.parties.retain(|p| party(&p.ua));", "    kept.parties.retain(|p| party(&p.ua) || true);")], sdk_test("--test confidential_tax_read tax_batch_", POOL), "[true, true, true]"),
    ("pqz-batch-kems-are-kept-whole", [(_PY, "    kept.kems.retain(|k| sealed(&k.ua));", "    kept.kems.retain(|k| sealed(&k.ua) || true);")], sdk_test("--test confidential_tax_read tax_batch_", POOL), "[true, true, true]"),
    ("a-mismatch-is-a-missing-key", [(_PR, "                true => TaxRefusal::RecipientKeyMismatch.into(),\n                false => TaxRefusal::ReadUnverified.into(),", "                true => TaxRefusal::ReadUnverified.into(),\n                false => TaxRefusal::ReadUnverified.into(),")], sdk_test(_PB + "ztax_recipient_key_mismatch_named", POOL), "RECIPIENT_KEY_MISMATCH"),
    ("a-fee-payees-mismatch-is-built", [(_PZ, "            Some(Some(false)) => return Err(TaxRefusal::RecipientKeyMismatch.into()),", "            Some(Some(false)) => {}")], sdk_test(_PB + "ztax_recipient_key_mismatch_named", POOL), "account 3"),
    ("an-added-payees-mismatch-is-kept", [(_PR, "        false => Err(TaxRefusal::RecipientKeyMismatch.into()),\n    }\n}", "        false => Err(TaxRefusal::ReadUnverified.into()),\n    }\n}")], sdk_test(_PB + "ztax_recipient_key_mismatch_named", POOL), "added at a retry"),
    ("a-gateways-mismatch-is-no-path", [(_PT, "        false if mismatch => TaxRefusal::RecipientKeyMismatch.into(),", "        false if mismatch => SdkError::SubmitPathNone,")], sdk_test(_PP + "zpool_tax_relayer_key_mismatch_named", POOL), "RECIPIENT_KEY_MISMATCH"),
    ("a-note-reads-its-payees-assignment", [(_PR, ".flat_map(|from| [from].into_iter().chain(&sellers));", ".chain(&sellers).flat_map(|from| [from]);")], sdk_test(_PP + "zpool_tax_reads_no_assignment", POOL)),
    ("a-missing-part-refuses-nothing", [("clients/scaas-sdk/src/op/gas.rs", "return form.map_or(Ok(None), |_| Err(SdkError::GasUnquoted));", "return form.map_or(Ok(None), |_| Ok(None));")], sdk_test(_PB + "ztax_fit_missing_part_named", POOL), "the signer's"),
    ("no-row-of-the-form-is-refused", [("clients/scaas-sdk/src/op/gas.rs", "return form.map_or(Ok(None), |_| Err(SdkError::GasUnquoted));", "return form.map_or(Err(SdkError::GasUnquoted), |_| Err(SdkError::GasUnquoted));")], sdk_test(_PB + "ztax_fit_", POOL)),
    ("a-longer-name-is-the-error", [(_PN, "any(|w| w == name || selector(w))", "any(|w| w.contains(name) || selector(w))")], sdk_test(_PW1, POOL), "Yet"),
    ("an-arguments-bytes-are-the-error", [(_PN, "if depth == 0 && !w.is_empty() {", "if !w.is_empty() {")], sdk_test(_PW1, POOL), "TaxAccountMismatch"),
    ("a-selector-anywhere-is-the-error", [(_PN, "w.get(..10).is_some_and(|h| h.eq_ignore_ascii_case(&id))", "w.contains(id.trim_start_matches(\"0x\"))")], sdk_test(_PW1, POOL)),
    ("a-replaced-transaction-holds", [(_PS, "        tried.is_empty() || read.is_some_and(past)\n", '        tried.is_empty() || (self.detail != "TxReplaced" && read.is_some_and(past))\n')], sdk_test(_PSELF + "holds_its_gateway", POOL), "replaced"),
    ("a-second-own-transaction-reads-as-first", [(_PU, _PC, "    if row.raw.is_none() {\n")], sdk_test(_PSELF + "holds_its_gateway", POOL), "the second one's nonce is free"),
    ("a-sent-ones-nonce-goes-back", [(_PU, _PC, "    {\n")], sdk_test(_POWN, POOL), "the sent one holds it"),
    ("a-given-back-mark-outlives-its-transaction", [(_PU, "                        .remove(&row.op);\n                }\n                send(", "                        .len();\n                }\n                send(")], sdk_test(_POWN, POOL), "nothing took its nonce"),
    ("a-cut-send-keeps-the-refusal", [(_PU, "                row.detail = format!(\"{:?}\", InFlight::Signed);\n                // it ended meanwhile", "                // it ended meanwhile")], sdk_test(_PSELF + "holds_its_gateway", POOL), "is still signed SimRefused"),
    ("a-decided-rows-proof-is-still-held", [(_PR, "(names(why, REJECTED) && (!row.may_land() || holds(row, b)))", "(names(why, REJECTED) && holds(row, b))")], sdk_test(_PB + "ztax_proof_rejected_of_a_decided_row_reads", POOL), "decided"),
    ("a-paid-request-prints", [("clients/scaas-sdk/src/confidential/pool_notes.rs", "crate::text::name_only!(Paid);", "impl std::fmt::Debug for Paid {\n    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n        write!(f, \"Paid {}\", self.request)\n    }\n}")], sdk_test(_PLOG, POOL), "Paid "),
    ("a-fee-leg-prints", [("clients/ua-rs/src/tax.rs", "name_alone!(FeeLeg, TaxedAmounts);", "name_alone!(TaxedAmounts);"), ("clients/ua-rs/src/tax.rs", "#[derive(Clone, Copy, PartialEq, Eq)]\npub struct FeeLeg {", "#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub struct FeeLeg {")], sdk_test(_PLOG, POOL), "FeeLeg { amount"),
    ("a-pqz-transfer-prints", [("clients/scaas-sdk/src/confidential/pqz_debit.rs", "crate::text::name_only!(PqzTransfer, PqzLeg, PqzTransferMulti);", "crate::text::name_only!(PqzLeg, PqzTransferMulti);"), ("clients/scaas-sdk/src/confidential/pqz_debit.rs", "#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]\n#[cfg_attr(feature = \"uniffi\", derive(uniffi::Record))]\n#[serde(deny_unknown_fields)]\npub struct PqzTransfer {", "#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]\n#[cfg_attr(feature = \"uniffi\", derive(uniffi::Record))]\n#[serde(deny_unknown_fields)]\npub struct PqzTransfer {")], sdk_test(_PLOG + "_of_pqz", POOL), "PqzTransfer { signer"),
    ("an-attempt-prints-its-change", [(_PW, ".field(\"job_reason\", &self.job_reason)", ".field(\"job_reason\", &self.job_reason)\n            .field(\"change\", &self.change)")], sdk_test(_PLOG, POOL), "ZetherAnonAttempt { op"),
    ("a-pay-body-prints-otherwise", [("clients/scaas-sdk/src/wallet/ops.rs", "format!(\"{:?} {} {:?}\", m.pay_no, m.save, m.body)", "format!(\"{:?} {} {:#?}\", m.pay_no, m.save, m.body)")], sdk_test("--lib wallet::ops::tests::a_derived_salt_is_pinned", POOL), "0xdad6d7dc"),
    ("a-notes-label-prints", [("clients/scaas-sdk/src/confidential/pool_notes.rs", "    ZetherAnonNote,\n    ZetherAnonCredit,\n", "    ZetherAnonCredit,\n"), ("clients/scaas-sdk/src/confidential/pool_notes.rs", "pub struct ZetherAnonNote {", "#[derive(Debug)]\npub struct ZetherAnonNote {")], sdk_test(_PLOG, POOL), "ZetherAnonNote { root"),
    ("a-recovered-lines-root-prints", [("clients/ua-rs/src/wallet/pool/recover.rs", "name_alone!(\n    RecoveredSpend,\n    RecoveredLine,\n", "impl core::fmt::Debug for RecoveredLine {\n    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {\n        f.debug_struct(\"RecoveredLine\").field(\"root\", &self.root).finish()\n    }\n}\nname_alone!(\n    RecoveredSpend,\n")], sdk_test(_PLOG, POOL), "RecoveredLine { root"),
]
