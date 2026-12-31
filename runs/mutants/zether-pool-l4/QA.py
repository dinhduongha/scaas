# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Round B's rows of the wallet library: S2-03, S2-04 (a fault of the device is no refusal), S2-05 (the counter's end), S2-06 (counts
# first), S2-07 (the taxed withdraw's sizes before its bytes), R2-07 (the unbound row).
_QAB = "clients/zether-prover/pool/src/tax_bytes.rs"
_QAT = "clients/ua-rs/src/facade/zether_tax.rs"
_QAZ = "clients/ua-rs/src/facade/zether.rs"
_QAR = "clients/ua-rs/src/wallet/pool/recover.rs"
_QAW = "clients/ua-rs/src/wallet/pool/withdraw.rs"
_QAH = "clients/ua-rs/src/wallet/pool/hidden.rs"
_QAD = "clients/ua-rs/src/facade/zether_pool/typed.rs"
_QAL = "clients/ua-rs/src/facade/zether_pool/link.rs"
_QAS = "clients/scaas-sdk/src/confidential/zether_received.rs"
_QAA = "clients/scaas-sdk/src/confidential/pool_audit.rs"
_QASIZES = "cd clients/zether-prover/pool && CARGO_INCREMENTAL=0 ../../../scripts/capped cargo test --release --locked --offline --features test-hooks --test tax_bytes tax_sizes_refused_before_decoding"


def _uaqa(test, name):
    return f"cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features zether,vectors --test {test} {name}"


_QAREAD = ".map_err(|_| Error::Argument)"
TASKS["QA"] = [
    ("keys-uncounted", [(_QAB, "if self.keys.len() != 2 + usize::from(self.block.fee_leg()) {", "if self.keys.is_empty() {")], _QASIZES, "edit 0"),
    ("legs-uncounted", [(_QAB, "if self.legs.len() != st.keys.len() {", "if self.legs.is_empty() {")], _QASIZES, "edit 2"),
    ("range-proofs-unmeasured", [(_QAB, "if self.range_proofs.len() != ranges {", "if self.range_proofs.len() < ranges {")], _QASIZES, "edit 4"),
    ("an-envelope-twice", [(_QAB, "a.role < b.role", "a.role <= b.role")], _QASIZES, "edit 11"),
    ("envelope-unmeasured", [(_QAB, "e.bytes.len() != ENVELOPE_LEN", "e.bytes.is_empty()")], _QASIZES, "edit 8"),
    ("typed-envelope-of-any-size", [(_QAD, "sized(get(x, name)?, &[0, ENVELOPE_LEN])?", "sized(get(x, name)?, &[0, ENVELOPE_LEN - 1, ENVELOPE_LEN])?")], _uaqa("zpool_tax_build", "zpool_tax_builds_the_entry"), "/envelopePayee: 1679 bytes"),
    ("typed-memo-of-any-size", [(_QAD, 'get(f, "splitMemo")?, &[24])?', 'get(f, "splitMemo")?, &[23, 24])?')], _uaqa("zpool_tax_build", "zpool_tax_builds_the_entry"), "/splitMemo: 23 bytes"),
    ("no-memory-refuses-the-credit", [(_QAT, "state::taxed_credit(p, k).map_err(run_error)", "state::taxed_credit(p, k)" + _QAREAD)], _uaqa("ztax_read", "ztax_device_fault_is_no_refusal"), "no memory"),
    ("table-size-refuses-the-credit", [(_QAT, "            state::device_bits(&v)" + _QAREAD + "?;\n", "")], _uaqa("ztax_read", "ztax_device_fault_is_no_refusal"), "no such table"),
    ("no-memory-is-a-bad-value", [(_QAZ, "ZError::Memory(_) | ZError::Generators(_) => Error::InternalFault,", "ZError::Generators(_) => Error::InternalFault,")], _uaqa("ztax_read", "ztax_device_fault_is_no_refusal"), "no memory"),
    ("failed-generator-is-a-bad-value", [(_QAZ, "        ZError::Rng => Error::Rng,\n", "")], _uaqa("ztax_read", "ztax_failed_generator_is_no_argument"), "Some(Rng)"),
    ("failed-pool-generator-is-a-bad-value", [(_QAW, "SigmaError::Rng => Error::Rng,", "SigmaError::Rng => Error::Argument,")], _uaqa("zpool_tax_build", "zpool_tax_failed_generator_is_no_argument"), "Wallet(Rng)"),
    ("no-memory-is-an-unknown-amount", [(_QAR, "Some(e) => return Err(crate::facade::zether::prover_error(e)),", "Some(_) => PoolAmount::Unknown,")], _uaqa("zpool_tax_read", "zpool_tax_device_fault_is_no_answer"), "no memory"),
    ("table-size-is-an-unknown-amount", [(_QAR, "            state::device_bits(w)" + _QAREAD + "?;\n", "            let _ = w;\n")], _uaqa("zpool_tax_read", "zpool_tax_device_fault_is_no_answer"), "no such table"),
    ("no-memory-refuses-the-link", [(_QAL, "let r = self.with_key(|k| state::run(&p, k, &mut OsRng).map_err(run_error))?;\n        if let Some(x)", "let r = self.with_key(|k| state::run(&p, k, &mut OsRng)" + _QAREAD + ")?;\n        if let Some(x)")], _uaqa("zether_pool_link_read", "device_fault_is_no_refusal"), "InternalFault"),
    ("no-memory-refuses-the-taxed-copies", [(_QAL, "let r = self.with_key(|k| state::run(&p, k, &mut OsRng).map_err(run_error))?;\n            let c", "let r = self.with_key(|k| state::run(&p, k, &mut OsRng)" + _QAREAD + ")?;\n            let c")], _uaqa("zpool_tax_read", "zpool_tax_auditor"), "InternalFault"),
    ("failed-ragequit-generator-is-a-bad-value", [("clients/zether-prover/pool/src/sigma.rs", "    let proof = os_seed().and_then(|mut seed| {", "    let proof = os_seed().map_err(|_| SigmaError::Input(\"the ragequit proof\")).and_then(|mut seed| {")], _uaqa("zether_pool_ragequit_exit", "failed_generator_is_no_argument"), "Some(Rng)"),
    ("failed-deposit-generator-is-a-bad-value", [(_QAH, "&s)\n        .map_err(super::withdraw::pool_error)?;", "&s)\n        " + _QAREAD + "?;")], _uaqa("zether_pool_deposit_hidden", "failed_generator_is_no_argument"), "the deposit"),
    ("failed-transfer-generator-is-a-bad-value", [(_QAH, "                a.acc,\n                balance,\n                rng,\n            )\n            .map_err(prover_error)", "                a.acc,\n                balance,\n                rng,\n            )\n            " + _QAREAD)], _uaqa("zether_pool_deposit_hidden", "failed_generator_is_no_argument"), "the call's transfer"),
    ("failed-withdraw-generator-is-a-bad-value", [(_QAW, "wit).map_err(pool_error)", "wit)" + _QAREAD)], _uaqa("zether_pool_withdraw", "failed_generator_is_no_argument"), "Some(Rng)"),
    ("failed-signature-generator-is-a-bad-value", [(_QAH, "schnorr::sign(k, &m, rng).map_err(prover_error)", "schnorr::sign(k, &m, rng)" + _QAREAD)], _uaqa("zether_pool_deposit_hidden", "failed_generator_is_no_argument"), "the signature"),
    ("counter-stays-at-its-end", [(_QAT, "handled.checked_add(read).ok_or(Error::Argument)?", "handled.saturating_add(read)")], _uaqa("ztax_read", "ztax_credits_at_the_counters_end"), "read again"),
    ("credits-uncounted", [(_QAT, "if words.len() > CREDITS_MAX {", "if words.len() > 2 * CREDITS_MAX {")], _uaqa("ztax_read", "ztax_credits_counted_first"), "Some(Argument)"),
    ("transfers-uncounted", [(_QAR, "            || input.transfers.len() > crate::facade::zether_pool::cmd::POOL_RUN_WORDS\n", "")], _uaqa("zpool_tax_read", "zpool_tax_recover_counts_the_words"), "transfers"),
    ("pool-credits-uncounted", [(_QAR, "            || input.credits.len() > crate::facade::zether_pool::cmd::POOL_RUN_WORDS\n", "")], _uaqa("zpool_tax_read", "zpool_tax_recover_counts_the_words"), "credits"),
    ("auditor-asks-with-no-such-table", [(_QAA, "        device_bits(&bits).map_err(|_| SdkError::Argument)?;\n", "        let _ = (&bits, device_bits);\n")], sdk_test("--lib -- pool_audit::tests::no_such_table_refuses_the_scan", POOL), "Refused"),
    ("seller-reads-past-the-counter", [(_QAS, "    for before in (handled..last).take(CREDITS_MAX) {\n        let seq = be(before + 1);", "    for before in (handled.saturating_add(1)..=last).take(CREDITS_MAX) {\n        let seq = be(before);")], sdk_test("--lib -- zether_tax_seller::tests::credits_at_the_counters_end", POOL), "overflow"),
    ("unbound-relayer-hashed", [("clients/zether-prover/src/typed.rs", "b.extend(if unbound { [0; 32] } else { word });", "b.extend(if unbound && word == [0; 32] { [0; 32] } else { word });")], "cd clients/zether-prover && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --release --locked --offline --test typed_ops every_zether_row", "UAZetherPayWithTax unbound"),
]
