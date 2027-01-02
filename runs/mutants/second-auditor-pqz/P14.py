# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task P14: PQZ payments with a second auditor in `scaas-sdk` (SAU-0070), and the job of a token that takes a proof by its hash
(CTR-PQZ-0082)."""

_SDK14 = "clients/scaas-sdk"
_CONF14 = f"{_SDK14}/src/confidential"
_SUBMIT14 = f"{_SDK14}/src/op/submit.rs"
_CELL14 = "vault,account,wallet,pqz,pqz-set-n2304-kmax4096,admin,user-profile,test-hooks"


def _sdk14(target, name):
    """One test of scaas-sdk on CI's PQZ cell: `target` `--lib` or `--test <file>`."""
    run = f"cargo test --locked -j 1 --features {_CELL14} {target} -- --exact {name}"
    return f"cd {_SDK14} && {CAPPED}{run}"


_debit = _sdk14("--test confidential_pqz", "a_hash_tokens_debit_names_its_proof")
_taxed = _sdk14("--test confidential_tax", "a_tax_payment_on_a_tokens_own_key_is_asked_at_its_request")
_pool = _sdk14("--test confidential_pqz_pool", "an_offchain_step_one_is_accepted_shown_and_asked")
_NAMED = "assertion `left == right` failed: mtx"


def _world14(name):
    """One test of the pool's scripted world, which the cell builds with the vectors' keys."""
    run = f"cargo test --locked -j 1 --features {_CELL14},vectors --lib -- --exact confidential::pqz_pool::{name}"
    return f"cd {_SDK14} && {CAPPED}{run}"


_EQ = "assertion `left == right` failed"
_OF = f"{_CONF14}/pqz_second.rs"
_POOL14 = f"{_CONF14}/pqz_pool"
_PAID = f"{_POOL14}/paid_second.rs"
_TAX14 = f"{_CONF14}/pqz_tax.rs"
_GOT = f"{_CONF14}/pqz_received.rs"
_names = _sdk14("--test confidential_second", "a_transfer_is_refused_by_the_tokens_names")
_shown = _sdk14("--test confidential_second", "a_transfer_is_shown_built_and_sent")
_cap = _sdk14("--test confidential_second", "the_payee_cap_is_the_tokens_view")
_got = _sdk14("--test confidential_pqz", "pqz_received_names_the_second_auditor")
_receiver = _sdk14("--test confidential_second", "an_unregistered_receiver_is_refused_before_the_proof")
_opening = _sdk14("--test confidential_pqz", "opening_holder::an_opening_debit_is_priced_by_its_own_row")
_payout = _world14("paid_second::tests::a_payout_is_refused_by_name_before_its_proof")
_decoys = _sdk14("--test confidential_second", "decoys_and_a_rebuild_keep_the_second_auditor_apart")
_mode = _sdk14("--test confidential_second", "the_word_is_of_one_record_mode_and_batch")
_taxword = _sdk14("--test confidential_second", "a_taxed_payment_is_shown_built_and_sent")
_record = _world14("tax_pay::tests::a_record_that_names_another_second_auditor_is_not_believed")
_payword = _world14("paid_second::tests::a_payouts_word_is_of_its_note_and_its_change")
_WORD = "    let shown = reviewed(&named, &fields)?;\n"
_TWORD = "            Some((n.ua, pqz_second::reviewed(n, &shown)?))\n"

TASKS["P14"] = [
    (
        "a-hash-tokens-job-without-the-hash",
        [(_SUBMIT14, "    if p.t.hash_carry {\n", "    if false {\n")],
        _debit,
        _NAMED,
    ),
    (
        "a-proof-tokens-job-with-the-hash",
        [(_SUBMIT14, "    if p.t.hash_carry {\n", "    if true {\n")],
        _debit,
        _NAMED,
    ),
    (
        "the-hash-lost-with-the-verdict",
        [(_SUBMIT14, 'if row.op_json.pointer("/args/proof_hash").is_some() {', "if false {")],
        _debit,
        _NAMED,
    ),
    (
        "the-carry-read-from-another-byte",
        [(f"{_CONF14}/pqz.rs", "    slot0[0] == 1\n", "    slot0[1] == 1\n")],
        _debit,
        _NAMED,
    ),
    (
        "a-debit-that-does-not-say-it",
        [(f"{_CONF14}/pqz_debit.rs", ".hash_carry(hash_carry(&r.slot0))", ".hash_carry(false)")],
        _debit,
        _NAMED,
    ),
    (
        "a-taxed-payment-that-does-not-say-it",
        [
            (
                f"{_CONF14}/pqz_tax.rs",
                "reads.hash_carry(super::pqz::hash_carry(&words.slot0))",
                "reads.hash_carry(false)",
            )
        ],
        _taxed,
        _NAMED,
    ),
    (
        "a-pool-that-does-not-say-it",
        [
            (
                f"{_CONF14}/pqz_pool/pages.rs",
                "hash_carry: crate::confidential::pqz::hash_carry(&slot0)",
                "hash_carry: false",
            )
        ],
        _pool,
        _NAMED,
    ),
    # SAU-0070, a payment from a balance
    (
        "no-payee-cap",
        [(_OF, "if audited && payees > cap {", "if false {")],
        _cap,
        "4 true 8: None",
    ),
    (
        "the-cap-without-the-states-auditor",
        [(_OF, "if audited && payees > cap {", "if payees > cap {")],
        _cap,
        "4 false 8: Some(",
    ),
    (
        "several-payees-on-an-opening-token",
        [(_OF, "if (m > 1 && opens.opening()) || !", "if !")],
        _sdk14("--test confidential_second", "several_payees_on_an_opening_token_are_refused_first"),
        _EQ,
    ),
    ("a-party-as-second-auditor", [(_OF, "match parties.contains(&self.ua) {", "match false {")], _names, _EQ),
    (
        "another-payments-word",
        [(f"{_CONF14}/second_shared.rs", "is_some_and(|c| *c != w)", "is_some_and(|_| false)")],
        _shown,
        _EQ,
    ),
    (
        "an-offchain-token-let-through",
        [(_OF, "    match offchain {\n        true => Err", "    match false {\n        true => Err")],
        _sdk14("--test confidential_second", "an_offchain_token_is_refused_by_name"),
        _EQ,
    ),
    (
        "a-key-nobody-proved",
        [
            (
                f"{_CONF14}/tax_read.rs",
                "TokenKeyClass::Registry => held && p.proven,",
                "TokenKeyClass::Registry => held,",
            )
        ],
        _sdk14("--test confidential_second", "a_missing_key_is_named_with_its_registration"),
        "proven false: None",
    ),
    (
        "an-offchain-transfer-by-the-chains-row",
        [(_OF, 'Some(true) => ".offchain",', 'Some(true) => "",')],
        _sdk14("--lib", "confidential::pqz_second::tests::a_transfers_row_is_named_by_its_token"),
        _EQ,
    ),
    (
        "a-debit-without-its-proof-by-the-others-row",
        [(f"{_SDK14}/src/op/gas.rs", "(false, false) => OFFCHAIN_HASH,", "(false, false) => OFFCHAIN,")],
        _sdk14("--lib", "op::gas::tests::a_debit_without_its_proof_has_its_own_row"),
        _EQ,
    ),
    (
        "an-opening-debit-by-the-plain-row",
        [(f"{_SDK14}/src/op/prepared.rs", "offchain(true, self.sealed)", "offchain(true, false)")],
        _opening,
        f"{_EQ}: mtx",
    ),
    (
        "an-opening-debit-by-the-plain-measured-row",
        [(f"{_SDK14}/src/op/prepared.rs", "offchain(true, self.sealed)", "offchain(true, false)")],
        _sdk14("--test confidential_pqz", "opening_holder::a_transfers_measured_row_is_its_tokens"),
        "mtxConfidentialTransferSingle path=offchain,opening=1, its row true, block 200000000",
    ),
    (
        "an-opening-by-hash-by-the-row-of-none",
        [(f"{_SDK14}/src/op/gas.rs", "(false, true) => OFFCHAIN_HASH_OPENING,", "(false, true) => OFFCHAIN_HASH,")],
        _sdk14("--lib", "op::gas::tests::an_offchain_debit_takes_its_own_compiled_row"),
        "its own figure",
    ),
    (
        "an-absent-opening-row-falls-back",
        [(f"{_SDK14}/src/op/prepared.rs", "if row != entry || self.sealed =>", "if row != entry =>")],
        _opening,
        f"{_EQ}: mtx",
    ),
    (
        "a-transfer-without-the-auditors-copy-by-the-other-row",
        [(_OF, 'if self.audited { "audited" } else { "no-copy" },', 'if true { "audited" } else { "no-copy" },')],
        _sdk14("--test confidential_second", "every_measured_form_is_quoted"),
        f"{_EQ}: 8 payees, both false",
    ),
    (
        "a-step-b-with-a-second-auditor-by-its-twins-row",
        [
            (
                f"{_POOL14}/gas.rs",
                'Entry::StepB if m.second => "mtxPoolWithdrawStepBSecondAuditor",',
                'Entry::StepB if m.second => "mtxPoolWithdrawStepB",',
            )
        ],
        _world14("gas::tests::a_payout_with_a_second_auditor_has_its_own_rows"),
        "panicked at",
    ),
    (
        "a-payee-without-a-key-shown",
        [(_OF, "    b.registered(&legs_ua)?;\n", "")],
        _receiver,
        f"{_EQ}: 0",
    ),
    (
        "a-seller-without-a-key-shown",
        [(_TAX14, "    k.registered(&[k.payee, k.tax_account])?;\n", "")],
        _receiver,
        f"{_EQ}: 0",
    ),
    (
        "a-fee-payee-without-a-key-shown",
        [(_TAX14, "    k.registered(fee.map(|f| f.payee).as_slice())?;\n", "")],
        _receiver,
        f"{_EQ}: 3",
    ),
    # the pool
    (
        "the-payee-as-second-auditor-of-a-payout",
        [(_PAID, "match ua == recipient || Some(ua) == auditor {", "match Some(ua) == auditor {")],
        _payout,
        f"{_EQ}: the payee",
    ),
    (
        "the-signed-struct-without-the-second-auditor",
        [(_PAID, '["secondAuditorUA", "secondAuditorKeyVersion", "payId"]', '["secondAuditorUA", "payId"]')],
        _world14("paid_second::tests::a_payout_is_shown_then_built_with_its_word"),
        "panicked at",
    ),
    (
        "a-hidden-fee-that-does-not-fit-without-the-public-one",
        [(f"{_POOL14}/tax.rs", "true => t.cost(&public),", "true => Ok(None),")],
        _world14("tax::tests::pool_tax_fit_second"),
        "panicked at",
    ),
    (
        "a-step-a-by-its-twins-event",
        [(f"{_POOL14}/withdraw.rs", "(Form::TwoStep, true) => 7,", "(Form::TwoStep, true) => 3,")],
        _world14("withdraw::tests::a_first_spend_ends_by_the_struct_it_proved"),
        "assertion failed: form == Form::Public",
    ),
    (
        "a-step-b-by-its-twins-event",
        [(f"{_POOL14}/owed.rs", "_ if modes.second => 8,", "_ if false => 8,")],
        _world14("paid_second::tests::a_step_b_names_its_step_as_second_auditor"),
        "panicked at",
    ),
    (
        "a-taxed-step-b-by-its-twins-event",
        [(f"{_POOL14}/tax_pay.rs", "event: if b.modes.second { 10 } else { 6 },", "event: 6,")],
        _world14("tax_pay::tests::pool_tax_with_a_second_auditor"),
        "assertion failed: matches!(ends",
    ),
    (
        "a-step-a-silent-on-the-way-that-does-not-fit",
        [(f"{_POOL14}/spend.rs", "of_second.push(second::only_untaxed());", "")],
        _world14("tax_pay::tests::an_untaxed_step_a_with_a_second_auditor_names_the_ways_out"),
        _EQ,
    ),
    # the reads
    (
        "a-list-that-is-not-compared",
        [
            (
                f"{_CONF14}/pqz_second_read.rs",
                "[t.slot0, t.psid], Some(self.listed))",
                "[t.slot0, t.psid], Some(self.stored.entry_ref))",
            )
        ],
        _world14("second_read_tests::a_second_auditor_s_read_is_refused_by_name"),
        f"{_EQ}: not in the list",
    ),
    (
        "a-received-blob-of-another-entry",
        [(_GOT, "at.named().ok().filter(|_| b.names(ptr))?", "at.named().ok()?")],
        _got,
        "panicked at",
    ),
    (
        "a-received-payment-silent-on-its-second-auditor",
        [(_GOT, "_ => w.second(s),", "_ => None,")],
        _got,
        "panicked at",
    ),
    (
        "a-received-leg-by-the-first-place",
        [(_GOT, "let leg = legs.iter().position(|l| l.0 == p.ua)?;", "let leg = 0;")],
        _got,
        _EQ,
    ),
    # whom a payment names, and the word it takes
    (
        "the-second-auditor-drawn-as-a-decoy",
        [(_OF, "&pays, r.decoys, &[named.ua])", "&pays, r.decoys, &[])")],
        _decoys,
        _EQ,
    ),
    (
        "the-record-believed-against-the-rows-choice",
        [(f"{_POOL14}/owed.rs", "        if !same {\n", "        if false {\n")],
        _record,
        "another",
    ),
    (
        "the-record-believed-against-the-payments-choice",
        [(f"{_POOL14}/tax_pay.rs", "if s.second.map(|ua| (ua, pay_id)) != named {", "if false {")],
        _record,
        "another",
    ),
    (
        "a-taxed-payment-by-any-word",
        [
            (
                _TAX14,
                _TWORD,
                "            let n = second_shared::Named { confirm: None, ..n.clone() };\n"
                "            Some((n.ua, pqz_second::reviewed(&n, &shown)?))\n",
            ),
            (_TAX14, "use super::second_shared::{", "use super::second_shared::{self, "),
        ],
        _taxword,
        _EQ,
    ),
    (
        "a-record-mode-outside-the-word",
        [
            (
                _OF,
                "    fields.push(record_mode(commit));\n" + _WORD,
                _WORD.replace("let shown", "let mut shown") + "    shown.fields.push(record_mode(commit));\n",
            )
        ],
        _mode,
        f"{_EQ}: compact",
    ),
    (
        "a-batch-outside-the-word",
        [
            (_OF, '        own("payment.batch", batch.to_string()),\n', ""),
            (
                _OF,
                _WORD,
                _WORD.replace("let shown", "let mut shown")
                + '    shown.fields.push(own("payment.batch", batch.to_string()));\n',
            ),
        ],
        _mode,
        f"{_EQ}: another batch",
    ),
    (
        "a-taxed-record-mode-outside-the-word",
        [
            (
                _TAX14,
                "            shown.push(pqz_second::record_mode(form.memo));\n" + _TWORD,
                """\
            let mut of = pqz_second::reviewed(n, &shown)?;
            of.fields.push(pqz_second::record_mode(form.memo));
            Some((n.ua, of))
""",
            ),
        ],
        _taxword,
        _EQ,
    ),
    (
        "a-payouts-word-without-its-note",
        [
            (
                f"{_POOL14}/spend.rs",
                """\
                PqzAnonNoteId::Deposit { deposit_no } => format!("deposit {deposit_no}"),
                PqzAnonNoteId::Leaf { index } => format!("leaf {index}"),
            },
        ),
        line("note.position", &r.position.to_string()),
""",
                """\
                _ => "one of them".to_owned(),
            },
        ),
""",
            )
        ],
        _payword,
        f"{_EQ}: another note",
    ),
    (
        "a-payouts-word-without-its-payee",
        [
            (
                f"{_POOL14}/spend.rs",
                "    out.extend(change(r, rest));\n    out\n",
                """\
    out.push(line("change", &rest.to_string()));
    out.push(line("payee", "self"));
    out
""",
            )
        ],
        _payword,
        f"{_EQ}: another payee",
    ),
]
