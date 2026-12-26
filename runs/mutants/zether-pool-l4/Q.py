# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The rows of the last review of the taxed payments (Codex C3, S1, S3, R2 to R6; Opus SO-1's S-7, SO-2), each fix without itself.
_QS = "clients/scaas-sdk/src/op/state.rs"
_QT = "clients/scaas-sdk/src/confidential/zether_tax.rs"
_QD = "clients/scaas-sdk/src/confidential/zether_tax_read.rs"
_QA = "clients/scaas-sdk/src/confidential/pool_tax.rs"
_QW = "clients/scaas-sdk/src/confidential/pool_withdraw.rs"
_QX = "clients/scaas-sdk/src/confidential/pqz_tax.rs"
_QI = "clients/scaas-sdk/src/tax/invoice.rs"
_QU = "clients/ua-rs/src/facade/tax_read.rs"
_QB = "--lib confidential::zether_tax::tests::"
_QP = "--lib confidential::pool_tax::tests::pay::"
_QQ = "--test confidential_tax "


def _ua(test, name):
    return f"cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features vectors,zether --test {test} {name}"


_QE = sdk_test(
    "--lib op::state::tests::a_stored_pool_row_and_payment_are_kept_by_every_build",
    "user-profile,test-hooks --no-default-features",
)
TASKS["Q"] = [
    # a row is read whole by every build: a field the build without `evm` has not, or does not read
    ("attempt-is-of-the-build-with-evm", [(_QS, "    pub attempt: Option<super::row::Attempt>,", "    #[cfg(feature = \"evm\")]\n    pub attempt: Option<super::row::Attempt>,")], _QE, "a stored item is read"),
    ("pool-row-is-of-the-build-with-evm", [(_QS, "    pub pool: Option<super::row::PoolRow>,", "    #[cfg_attr(not(feature = \"evm\"), serde(skip))]\n    pub pool: Option<super::row::PoolRow>,")], _QE, "a stored item is read"),
    # C3-1: the registry's hash of a key
    ("kem-hash-not-compared", [(_QU, "    if r.version != latest || !hashed || (", "    let _ = hashed;\n    if r.version != latest || (")], _ua("ztax_build", "ztax_kem_cache_fresh_hash")),
    # S1-01: two attempts that leave one change
    ("attempts-told-by-the-note", [(_QD, "            None => r.digest == b.salt,", "            None => r.pool.is_some() && b.note.is_some(),")], sdk_test(_QP + "taxpay_attempts_with_one_change", POOL)),
    # S1-02, R5-17: a prepare writes nothing, on the balance, from a note and on PQZ
    ("prepare-writes-what-it-saw", [(_QT, "                false => looks.push((r, follow::look(sdk, &r.op).await?)),", "                false => looks.push((r, op.state(r.op.clone()).await?)),")], sdk_test(_QB + "taxpay_prepare_writes_nothing", POOL)),
    ("prepare-from-a-note-writes-what-it-saw", [(_QW, "            false => follow::look(sdk, &r.op).await,", "            false => op.state(r.op.clone()).await,")], sdk_test(_QP + "taxpay_prepare_writes_nothing", POOL)),
    ("prepare-from-a-note-keeps-the-dead-job", [(_QW, "                    if write {\n", "                    if write || dead {\n")], sdk_test(_QP + "taxpay_prepare_writes_nothing", POOL)),
    ("prepare-from-a-note-keeps-the-refusal", [(_QA, "        (Some(why), Some(k)) if fresh => k.report(sdk, &tries.rows, &why).await?,", "        (Some(why), Some(k)) if fresh || !why.is_empty() => k.report(sdk, &tries.rows, &why).await?,")], sdk_test(_QP + "taxpay_prepare_writes_nothing", POOL)),
    ("pqz-prepare-writes-what-it-saw", [(_QX, "            false => follow::look(sdk, &own.op).await?,", "            false => op.state(own.op.clone()).await?,")], sdk_test(_QQ + "taxpay_prepare_writes_nothing", POOL)),
    ("unwritten-expiry-frees", [(_QS, "super::OpState::Expired { .. } => Some(End::Expired),", "super::OpState::Expired { .. } => None,")], sdk_test(_QB + "taxpay_prepare_writes_nothing", POOL), "failed: passed"),
    ("unwritten-landing-is-built-beside", [(_QS, "super::OpState::Landed { .. } => Some(End::Landed),", "super::OpState::Landed { .. } => None,")], sdk_test(_QB + "taxpay_prepare_writes_nothing", POOL), "on another lane"),
    # F1-1, F1-2: of several operations a landing decides, whichever is looked at first
    ("first-look-decides", [(_QS, "seen.filter_map(end).max()", "seen.filter_map(end).next()")], sdk_test(_QB + "taxpay_second_attempt_landed", POOL), "PaymentNonceSpent"),
    ("first-look-decides-from-a-note", [(_QS, "seen.filter_map(end).max()", "seen.filter_map(end).next()")], sdk_test(_QP + "taxpay_second_attempt_landed", POOL), "LaneCommitted"),
    ("written-landing-gives-way-to-a-look", [(_QS, "ended: self.ended.max(new),", "ended: new.or(self.ended),")], sdk_test(_QB + "taxpay_second_attempt_landed", POOL), "PaymentNonceSpent"),
    ("pqz-spent-nonce-before-the-landing", [(_QX, "    if all.spent() {", "    if all.spent() || looks.iter().any(|x| matches!(x.1, crate::events::OpState::Consumed { .. })) {")], sdk_test(_QQ + "taxpay_landing_outlives_a_spent_nonce", POOL), "PaymentNonceSpent"),
    # F1-3, F1-4: the last tax account is of what was sent, from a note by the block of its read too
    ("last-account-of-an-unconfirmed-read", [(_QD, "r.was.map_or(r.read, |was| *was)", "r.read")], sdk_test(_QB + "ztax_last_account_is_the_one_paid", POOL)),
    ("last-account-of-a-note-without-its-block", [(_QA, "    let read_at = Some(p.record.read.block);", "    let read_at = Some(p.record.read.block).filter(|_| false);")], sdk_test(_QP + "zpool_tax_last_account_by_the_read_block", POOL)),
    # S1-03, R4-19: the last tax account of a balance's row, by the block of its read
    ("balance-row-has-no-parties", [(_QT, "    scaas_ua::derive_ua(ZETHER_KIND, &y?.concat(), false).ok()\n", "    let _ = y;\n    None\n")], sdk_test(_QB + "ztax_last_account_from_the_row", POOL)),
    ("last-account-by-the-signing-block", [(_QD, "Some((r.read_at?, account()?))", "Some((r.from_block, account()?))")], sdk_test(_QB + "ztax_last_account_by_the_read_block", POOL)),
    # S1-04: a Zether key moved names its own refusal
    ("moved-auditor-key-opens-a-rebuild", [("clients/scaas-sdk/src/op/row.rs", "    \"TransferExpired(uint256)\",\n", "    \"TransferExpired(uint256)\",\n    \"AuditorKeyMoved(bytes32,uint64,uint64)\",\n"), ("clients/scaas-sdk/src/op/row.rs", "const MOVED: [&str; 3] = [", "const MOVED: [&str; 4] = [")], sdk_test("--test confidential zether_rebuild_after_a_named_refusal_only", POOL)),
    # S1-05: the class's mode in the review
    ("mode-not-shown", [(_QT, "            own(\"payment.taxMode\", mode.to_string()),\n", ""), (_QT, "        let mode = mode.and_then(|c| c.mode)", "        let _ = mode.and_then(|c| c.mode)")], sdk_test(_QB + "ztax_shown_then_built", POOL)),
    # S-7: the chain halves, and the second submit across tokens
    ("live-row-of-another-chain-is-its-own", [(_QT, "        let here = |r: &Row| r.chain == chain && r.contract", "        let here = |r: &Row| r.contract")], sdk_test(_QB + "taxpay_record_of_another_token_is_lost", POOL)),
    ("record-of-another-chain-is-its-own", [(_QD, "(r.read.chain.as_str(), r.read.token) == (chain, t);", "(chain, r.read.token) == (chain, t);")], sdk_test(_QB + "taxpay_record_of_another_token_is_lost", POOL)),
    ("pqz-record-of-another-chain-is-its-own", [(_QX, "(k.read.chain.as_str(), k.read.token) == (r.chain.as_str(), t)", "k.read.token == t")], sdk_test(_QQ + "taxpay_record_of_another_token_is_lost", POOL)),
    ("second-submit-of-another-token-is-sent", [(_QS, "if now.as_ref() != paying.map(|p| &p.seen) {", "if now.is_some() != paying.is_some() {")], sdk_test(_QB + "taxpay_record_of_another_token_is_lost", POOL), "PreparedStale"),
    # R2-23: a paid reference after its row is gone
    ("paid-reference-forgotten-with-its-row", [(_QT, "        if gone || paid(", "        let _ = gone;\n        if paid(")], sdk_test(_QB + "ztax_warns_paid_pay_id_and_changed_account", POOL)),
    ("paid-reference-of-a-note-forgotten-with-its-row", [(_QT, "        if gone || paid(", "        let _ = gone;\n        if paid(")], sdk_test(_QP + "zpool_tax_cross_route_pay_id_warning", POOL)),
    ("kept-reference-taken-as-paid", [(_QD, "|(n, _)| landed.contains(n)", "|(n, _)| landed.contains(n) || !n.is_empty()")], sdk_test(_QB + "ztax_warns_paid_pay_id_and_changed_account", POOL)),
    # R3-F1: a file's entry is checked once here
    ("imported-kem-entry-is-checked", [(_QU, "        self.entries.contains(e) && !self.imported.contains(e)", "        self.entries.contains(e)")], _ua("ztax_build", "ztax_kem_cache_fresh_hash")),
    ("imported-kem-entry-is-never-checked-off", [(_QU, "        self.imported.retain(|x| *x != e);\n", "")], _ua("ztax_build", "ztax_kem_cache_fresh_hash")),
    # R3-F2: version 0 with its envelope
    ("version-0-is-no-envelope", [("clients/ua-rs/src/facade/zether_pool/typed.rs", "            (false, _) => envelopes.push(", "            (false, 1..) => envelopes.push(")], _ua("zpool_tax_build", "zpool_tax_builds_the_entry")),
    # R4-13: the split is the payer's word
    ("split-shown-as-checked", [("clients/ua-rs/src/wallet/pool/recover.rs", "s.map(PoolAmount::Unverified)", "s.map(PoolAmount::Value)")], _ua("zpool_tax_read", "zpool_tax_recover")),
    # SO-2: a reverted attempt may land
    ("reverted-attempt-not-shown", [(_QW, "    !s.is_terminal() || (r.payment.is_some() && matches!(s, OpState::Reverted { .. }))\n", "    let _ = r;\n    !s.is_terminal()\n")], sdk_test(_QP + "taxpay_reverted_row_binds", POOL)),
    ("reverted-attempt-of-another-payment-not-shown", [(_QA, "same && r.holds_nonce() && attempt(r)", "same && !r.terminal() && attempt(r)")], sdk_test(_QP + "taxpay_reverted_row_binds", POOL)),
    ("reverted-attempt-not-shown-to-a-withdraw", [(_QW, "same && r.holds_nonce() && !group", "same && !r.terminal() && !group")], sdk_test(_QP + "taxpay_reverted_row_binds", POOL)),
    # F1-6: the version an envelope names
    ("envelope-opened-under-version-1", [("clients/scaas-sdk/src/confidential/pool_read.rs", "        version,\n    };\n    match crate::line::view_at", "        version: version.min(1),\n    };\n    match crate::line::view_at")], sdk_test("--lib confidential::pool_tax::tests::zpool_tax_recovery_pages_only", POOL)),
    ("latest-key-read-as-version-1", [("clients/scaas-sdk/src/confidential/tax_shared.rs", "        family,\n        version,\n    };\n    let k = view_at", "        family,\n        version: version.min(1),\n    };\n    let k = view_at")], sdk_test(_QP + "zpool_tax_read_trace", POOL)),
    # R5-18: a record that does not open
    ("broken-record-is-none", [(_QD, "        let lost = was.is_some() && record.is_none();", "        let lost = false && record.is_none();")], sdk_test(_QB + "ztax_record_that_does_not_open_is_lost", POOL)),
    ("broken-record-of-a-note-is-none", [(_QA, "        tries.replaces(&mut fields);\n", "")], sdk_test(_QP + "taxpay_broken_record_is_said", POOL)),
    ("broken-pqz-record-is-none", [(_QX, "    let lost = slot.was.is_some() && held.is_none();", "    let lost = false;")], sdk_test(_QQ + "taxpay_broken_record_is_said", POOL)),
    # R6-09: a caller's word for a signature
    ("claim-of-a-signature-is-taken", [(_QI, "/// A decoded amount-hidden payment request, by its fields. An absent field is `None`, never a zero.\n#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]\n#[cfg_attr(feature = \"uniffi\", derive(uniffi::Record))]\n#[serde(deny_unknown_fields)]\n", "/// A decoded amount-hidden payment request, by its fields. An absent field is `None`, never a zero.\n#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]\n#[cfg_attr(feature = \"uniffi\", derive(uniffi::Record))]\n")], sdk_test("--test confidential_tax_invoice tax_invoice_claims_no_check", POOL)),
]
