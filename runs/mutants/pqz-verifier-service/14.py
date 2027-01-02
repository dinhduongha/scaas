# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 14: the pool's subjects from state, `poolAuth`, the sink key, the keys of the step after (VS-0018 steps 4 and 7)."""

_C = f"{SVC}/src/checks.rs"


def _m(name, old, new, test, path=_C, at="lean_pool_checks"):
    return (name, [(path, old, new)], svc(at, test), test)


TASKS["14"] = [
    _m(
        "sink-key-read-from-a-record",
        "if key.is_none() || stands != key.as_deref() {",
        "if key.is_none() || stands.is_none() {",
        "sink_key_not_the_seeds_expansion_is_key_sink_mismatch",
    ),
    _m(
        "note-owner-accepted-as-subject",
        "Ok(parties.find(|p| *p == subject))",
        "Ok(parties.next().map(|_| subject))",
        "public_withdraw_by_neither_relayer_nor_recipient",
    ),
    _m(
        "step-b-subject-from-the-request",
        "            Pool::StepB((b, _)) => {\n"
        "                let record = step_a(&b.nullifier).await.map_err(named)?;\n"
        "                [b.relayer.into_word(), record.recipient]\n",
        "            Pool::StepB((b, _)) => {\n"
        "                step_a(&b.nullifier).await.map_err(named)?;\n"
        "                [b.relayer.into_word(), subject]\n",
        "step_b_and_link_by_another_ua",
    ),
    _m(
        "pool-auth-drops-proof-hash",
        "op: r.clone(),\n                    proofHash: proof,",
        "op: r.clone(),\n                    proofHash: B256::ZERO,",
        "ragequit_auth_digest_equals_l3s_row",
        f"{SVC}/src/auth.rs",
        "--lib",
    ),
    _m(
        "op-9-checks-only-the-statements-keys",
        "            out.push((ua, version, o));",
        "            if o.is_some() {\n                out.push((ua, version, o));\n            }",
        "step_a_recipient_key_with_a_failing_r_reg_is_pop_invalid",
    ),
    _m(
        "step-a-skips-the-auditors-key",
        "            Pool::StepA((w,)) => {\n                keys.push((w.recipient, None, None));\n"
        "                let mode = self.read(at, token.at, IPqzToken::auditorModeCall {});\n                if mode.await? != 0 {",
        "            Pool::StepA((w,)) => {\n                keys.push((w.recipient, None, None));\n"
        "                let mode = self.read(at, token.at, IPqzToken::auditorModeCall {});\n                if mode.await? == u8::MAX {",
        "step_a_auditor_key_with_a_failing_r_reg_is_pop_invalid",
    ),
    _m(
        "step-a-key-bytes-from-the-request",
        "let key = self.stored_key(at, ua, t.scope(), version).await;",
        "let key = Ok::<_, Refusal>(r.statement.clone());",
        "step_a_with_valid_keys_signed",
    ),
    _m(
        "linked-withdraw-skips-the-auditors-key",
        "if !(w.linkCommit.w0.is_zero() && w.linkCommit.w1.is_zero()) {",
        "if w.linkCommit.w0 == U256::MAX {",
        "linked_withdraw_with_a_failing_auditor_key_is_pop_invalid",
    ),
    _m(
        "past-epoch-read-as-the-current-auditor",
        "if epoch == now.epoch {",
        "if epoch <= now.epoch {",
        "auditor_of_the_recorded_epoch",
    ),
]
