# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 13: the debits, the reads and the holder's roll-over on a token with the opening (CTR-PQZ-0037, PQP-0142, K3-0007)."""

_Q = f"{SDK}/src/confidential/pqz.rs"
_CALL = "clients/ua-rs/src/facade/pqz/opening_call.rs"
_HOLDER = "clients/ua-rs/src/facade/pqz/holder.rs"
_CALLS = (
    "cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --features pqz,pqz-set-n2304-kmax4096,vectors"
    " --test pqz3k handle::pool::an_opening_tokens_holder_calls"
)
_HOOKS = ",user-profile,test-hooks"
_DEBITS = sdk("an_opening_tokens_holder_reads_and_debits", "--test confidential_pqz", _HOOKS)
_MARKS = sdk("a_failing_credit_ends_the_sum_until_the_holder_marks_it", "--test confidential_pqz", _HOOKS)

TASKS["13"] = [
    (
        "opening-token-under-the-plain-id",
        [
            (
                _Q,
                '        words = json!({"chainUid": hex(chain_uid), "token": hex(token), "block": block, "psid": hex(&r.psid),\n',
                '        words = json!({"chainUid": hex(chain_uid), "token": hex(token), "block": block, "psid": hex(&pqzl),\n',
            )
        ],
        _DEBITS,
        "own false",
    ),
    (
        "shared-key-read-as-the-tokens",
        [
            (
                f"{SDK}/src/confidential/pqz_key.rs",
                "                    token: (n == 3).then_some(*token),\n",
                "                    token: Some(*token),\n",
            )
        ],
        _DEBITS,
        "own false",
    ),
    (
        "ungated-part-in-the-total",
        [
            (
                _HOLDER,
                "                Some(Checked::Skip(_)) if cut => break,\n",
                "                Some(Checked::Skip(_)) if cut => accepted.push(None),\n",
            ),
            # the gate asks the acceptance again: a defect of one of the two alone changes nothing
            (
                "clients/ua-rs/src/pqz3k/handle.rs",
                "            if !ok {\n                return Err(Refused::Window);\n",
                "            if !ok && e.accepted.is_some() {\n                return Err(Refused::Window);\n",
            ),
        ],
        _CALLS,
        "an_opening_tokens_holder_calls",
    ),
    (
        "failed-opening-marked-apart",
        [
            (
                _CALL,
                '        Ok(json!({"value": value, "p": p, "sendCounter": a.send_counter}))\n',
                "        let end = a.p_last + a.window_len() as u64;\n"
                '        Ok(json!({"value": value, "p": p, "sendCounter": a.send_counter, "failed": p < end}))\n',
            ),
            (
                _HOLDER,
                "    /// `f` over every entry of the window with its outcome",
                "    pub(crate) fn window_len(&self) -> usize {\n        self.window.len()\n    }\n\n    /// `f` over every entry of the window with its outcome",
            ),
        ],
        _CALLS,
        "what stands before it",
    ),
    (
        "mark-on-one-nodes-word",
        [
            (
                _Q,
                "        let set = o.words(&mut words, &x.account, agreed);\n",
                "        let set = o.words(&mut words, &x.account, agreed || !op7);\n",
            )
        ],
        _MARKS,
        "PolicyRefused",
    ),
    (
        "roll-over-holds-past-its-counter",
        [
            (
                f"{SDK}/src/confidential/hold.rs",
                '    let moved = super::pqz::u64_at(&a.value, 8) > num("rollSeq")?;\n',
                '    let moved = super::pqz::u64_at(&a.value, 8) > num("rollSeq")? && row.entry.is_empty();\n',
            )
        ],
        _MARKS,
        "LaneCommitted",
    ),
]
