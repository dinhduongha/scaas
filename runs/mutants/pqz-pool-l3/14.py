# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 14 (PQP-0026 to PQP-0028, PQP-0064, PQP-0114; the rulings of 2026-12-22): the withdraws' new security checks, each
# killed by its named test of tests/pqz_pool_withdraw.rs, run alone (feature vectors: the counters), with that test's own
# failure text. `step-b-amount-unchecked` is killed on the token WITHOUT openings (its first case), where no sealer guard runs:
# without the check the prover still refuses a wrong `w`, after the encryption, which the counter sees.
_W14 = f"{UA}/src/facade/pqz_pool/withdraw.rs"


def _t14(name):
    return ua_test(f"--features vectors --test pqz_pool_withdraw -- --exact {name}")


TASKS["14"] = [
    (
        "step-b-amount-unchecked",
        [(_W14, "        if amount_commitment(h.set, h.m, &h.pi, amount, &rho_w)? != r.cw {\n", "        if false && amount_commitment(h.set, h.m, &h.pi, amount, &rho_w)? != r.cw {\n")],
        _t14("step_b_amount_is_the_record_s"),
        "openings: false: another amount: nothing encrypted or proved",
    ),
    (
        "step-b-check-after-encryption",
        [
            (
                _W14,
                "            let (checked, rho_w) = l.checked_step_a(&h, t, r, a.amount)?;\n",
                "            let early = CheckedStepA::of(r.salt, a.amount.unwrap_or(0))?;\n            let _ = l.payout(t, &PayoutOp::StepB(early), &r.nullifier, &keys);\n            let (checked, rho_w) = l.checked_step_a(&h, t, r, a.amount)?;\n",
            )
        ],
        _t14("step_b_amount_is_the_record_s"),
        "nothing encrypted or proved",
    ),
    (
        "pass-skips-payee-term",
        [(_W14, "                || p.shown.payee != payee_terms(p.request)\n", "")],
        _t14("pass_refused_on_replaced_payee"),
        "replaced: the UA",
    ),
    (
        "pass-skips-change-value-term",
        [(_W14, "            Some(p) if p.shown.change != change => Err(Error::Argument),\n", "            Some(p) if false && p.shown.change != change => Err(Error::Argument),\n")],
        _t14("pass_refused_on_other_change_value"),
        "shown",
    ),
    (
        "second-pass-allowed",
        [(_W14, "        if (note.beta && !creator) || (a2.is_some() && (!creator || note.beta)) {\n", "        if (note.beta && !creator) || (a2.is_some() && !creator) {\n")],
        _t14("note_passed_twice_refused"),
        "no proof",
    ),
    (
        "auditor-key-off-record",
        [(_W14, "    key_on_record(rules.key_scope, r.key, r.open_kem, r.record)?;\n", "")],
        _t14("auditor_keys_held_to_their_record"),
        "another key",
    ),
]
