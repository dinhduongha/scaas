# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Ruling A8 (2026-12-23): a cosigner of step 1 that holds the group's PQZ key signs over the amount it recovered; one that does not
# is shown that the amount is the building member's word.
_FA = f"{UA}/src/facade/pqz_pool/deposit.rs"
_FB = f"{UA}/src/facade/pqz/step1.rs"
_FL = f"{UA}/src/facade/pqz/leg.rs"
_FR = f"{UA}/src/wallet/pool/recover.rs"
_DBG = ua_test("--lib -- --exact facade::pqz::leg::debug_holds_no_amount::debug_prints_no_hidden_amount")
_LEG = ua_test("--features vectors --test facade_pqz -- --exact a_leg_is_checked_or_refused_or_a_fault")
_AMT = ua_test("--features vectors --test pqz_pool_deposit -- --exact a_cosigner_with_the_key_checks_the_amount")
_READ = ua_test("--features vectors --test pqz_pool_deposit -- --exact v::the_amount_is_read_by_re_encryption")

TASKS["amount"] = [
    ("comparison-dropped", [(_FA, "        shown_is(hidden_deposit_amount(stmt, k)?.amount == shown.terms.amount)?;\n", "        hidden_deposit_amount(stmt, k)?;\n")], _AMT, "a false amount, checked on another deposit"),
    ("stated-shown-as-checked", [(_FA, "            checked: key.is_some(),\n", "            checked: true,\n")], _AMT, "no key"),
    ("checked-shown-as-stated", [(_FA, "            checked: key.is_some(),\n", "            checked: false,\n")], _AMT, "a key, shown as stated"),
    ("key-store-unchecked", [(_FA, "            one_store(k.store_id(), s)?;\n", "            let _ = one_store(k.store_id(), s);\n")], _AMT, "the key of another store"),
    ("leg-refusal-as-argument", [(_FB, "            LegCheck::Refused => Err(Error::PolicyRefused),\n", "            LegCheck::Refused => Err(Error::Argument),\n")], ua_test("--features vectors --test no_oracle -- --exact a_cosigners_amount_answers_no_crafted_query"), "query 0, 0"),
    ("another-receiver", [(_FB, "        if pk_t != pk_pool || *w(st::H_TO)? != crate::pqz_pool_sink() {\n", "        if *w(st::H_TO)? != crate::pqz_pool_sink() {\n")], _READ, "not the sink's key"),
    # the leg's check by itself
    ("leg-not-compared", [(_FL, "        let same = enc.0.u[..].ct_eq(l.u) & v_eq;\n", "        let same = enc.0.u[..].ct_eq(l.u) | v_eq;\n")], _LEG, "op 1: recipient's key changed"),  # B0 item 9: `|` takes a leg whose u alone compares; the recipient's key changes v, not u
    ("leg-another-key-refused", [(_FL, "        if l.pk_f != self.pk {\n            return Err(Error::Argument);\n        }\n", "")], _LEG, "another key debited"),
    ("leg-fault-as-refusal", [(_FL, "match self.leg_opened(l)? {", "match self.leg_opened(l).unwrap_or(None) {")], _LEG, "no recipient's key"),
    # B0 items 1 and 6 (row 16's class): `Debug` of a type that holds a hidden amount prints none
    ("pool-amount-debug-derived", [(_FR, "#[derive(Clone, Copy, PartialEq, Eq)]\npub enum PoolAmount {", "#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub enum PoolAmount {"), (_FR, "impl core::fmt::Debug for PoolAmount {", "impl PoolAmount {\n    #[allow(dead_code)]")], _DBG, "PoolAmount: Value(20015998343868)"),
    ("checked-amount-debug-derived", [(_FL, "#[derive(Clone, Copy, PartialEq, Eq)]\npub struct CheckedAmount(u64);", "#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub struct CheckedAmount(u64);"), (_FL, "impl core::fmt::Debug for CheckedAmount {", "impl CheckedAmount {\n    #[allow(dead_code)]")], _DBG, "CheckedAmount: CheckedAmount(20015998343868)"),
    ("leg-index-ignored", [(_FL, "l.aud, l.multi, &words", "l.aud, l.multi.map(|(m, _)| (m, 0)), &words")], _LEG, "op 7"),
]
