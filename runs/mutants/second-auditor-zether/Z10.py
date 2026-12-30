# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z10: the Zether signers and readers with a second auditor in `zether-prover` and `ua-rs` (SAU-0038, SAU-0040, SAU-0042)."""

_UA10 = "clients/ua-rs"
_AUD = f"{SRC}/aud2_state.rs"
_STATE = f"{SRC}/state.rs"
_FACADE = f"{_UA10}/src/facade/zether_second.rs"


def _ua10(file, name):
    """One test of ua-rs, by its name in one file."""
    return f"cd {_UA10} && {CAPPED and '../../' + CAPPED}cargo test --locked -j 2 --features vectors --test {file} -- --exact {name}"


_one = zp("state_second", "c_refuses_one_change")
_layout = zp("state_second", "c_refuses_another_layout")
_pool10 = zp("state_second", "the_pool_readers_take_the_two_words")
_built = _ua10("ztax_second", "second_transfer_built_and_read")
_refuses = _ua10("ztax_second", "second_transfer_refused")

_payout = _ua10("zpool_second", "second_withdraw_built_and_read")
_sent = f"cd clients/scaas-sdk && {CAPPED and '../../' + CAPPED}cargo test --locked -j 2 --features zether,zether-anon --lib -- ztax_sent_walks_the_counter"

TASKS["Z10"] = [
    (
        "the-form-read-from-a-length",
        [
            (
                _AUD,
                "if record.len() != 17 + point_len::<B>() * self.points(self.legs) || record[16] != byte {",
                "if record.len() < 17 || record[16] != byte {",
            )
        ],
        _layout,
        "one point more: accepted",
    ),
    (
        "the-layout-byte-not-read",
        [(_AUD, " || record[16] != byte {", " {")],
        _layout,
        "the other layout byte: accepted",
    ),
    (
        "a-leg-without-cs-copy",
        [(_AUD, "legs.iter().any(|(_, ct)| ct.c == o || ct.d == o)", "legs.iter().any(|(_, ct)| ct.d == o)")],
        _layout,
        "no C_aud2: accepted",
    ),
    (
        "the-two-words-not-required",
        [
            (
                _AUD,
                """        wordf(v, "entrySecondAuditor")?,
        wordf(v, "entrySecondAuditorMeta")?,
""",
                """        wordf(v, "entrySecondAuditor").unwrap_or_default(),
        wordf(v, "entrySecondAuditorMeta").unwrap_or_default(),
""",
            )
        ],
        zp("state", "auditor_read_refuses_one_change"),
        "entrySecondAuditor: prepare must refuse",
    ),
    (
        "not-held-to-cs-list",
        [
            (
                _AUD,
                """if one_word(v, "listWords", &add(&list, s.index))? != reference {""",
                """if one_word(v, "listWords", &add(&list, s.index))? == [0; 32] {""",
            )
        ],
        _one,
        "another reference in the list: accepted",
    ),
    (
        "another-second-auditor-reads",
        [(_AUD, "if s.ua != ua_of::<B>(y) {", "if s.ua == [0; 32] {")],
        _one,
        "another reader's location: accepted",
    ),
    (
        "the-origin-not-held-to-the-reference",
        [(_AUD, "            record_of(&t, &reference, &e)?;\n", "")],
        zp("state_second", "c_refuses_another_entrys_words"),
        "another entry: accepted",
    ),
    (
        "the-states-copy-not-held-to-the-meta-word",
        [(_STATE, "if (e.leg(j)?[3] != G::<B>::default()) != s.state_copy {", "if j > e.m {")],
        _one,
        "the state's copy denied or claimed: accepted",
    ),
    (
        "the-states-copy-read-from-d",
        [
            (
                _STATE,
                "let present = hidden.map_or(ct.c != o || ct.d != o, |s| s.state_copy);",
                "let present = ct.c != o || ct.d != o;",
            )
        ],
        _pool10,
        "the state's copy",
    ),
    (
        "the-states-auditor-without-its-copies",
        [
            (
                _STATE,
                """            if p.second.is_some_and(|s| !s.state_copy) {
                return Err("no copy for the state's auditor".into());
            }
""",
                "",
            )
        ],
        _pool10,
        "the state's copies",
    ),
    (
        "a-credit-of-another-kind",
        [
            (
                _STATE,
                "(3, 0, None) | (5, 0, Some(Form::PoolWithdraw)) => {",
                "(3, 0, None) | (3 | 5, 0, Some(Form::PoolWithdraw)) => {",
            )
        ],
        _pool10,
        "kind 3: accepted",
    ),
    (
        "the-cause-of-a-refused-disclosure-told",
        [(_STATE, "return p.map_err(|_| aud2_state::NO_DISCLOSURE.into());", "return p;")],
        zp("state_second", "c_discloses_its_copy"),
        "no disclosure of this copy",
    ),
    (
        "the-senders-recovery-takes-another-key",
        [(_AUD, "if e.leg(j)?[4] != g * *t || ua_of::<B>(&y_c) != s.ua {", "if e.leg(j)?[4] != g * *t {")],
        zp("state_second", "the_sender_recovers_no_other_copy"),
        "called `Result::unwrap_err()` on an `Ok` value",
    ),
    (
        "the-key-used-on-a-refused-record",
        [
            (
                _FACADE,
                """let p = prepared("secondAuditorRead", &self.y(), words)?;
        let r =""",
                """let p = prepared("secondAuditorRead", &self.y(), words)
            .or_else(|e| self.with_key(|_| Err(e)))?;
        let r =""",
            )
        ],
        _built,
        "the key unused",
    ),
    (
        "a-key-that-is-not-cs",
        [(_FACADE, "if c.ua == [0; 32] || ua != c.ua {", "if c.ua == [0; 32] {")],
        _refuses,
        "a key that is not C's",
    ),
    (
        "c-among-the-parties",
        [(_FACADE, "if parties.contains(&c.ua) {", "if parties.len() > 99 {")],
        _ua10("zpool_second", "second_pool_tax_refused"),
        "the payee",
    ),
    (
        "the-spends-kind-not-held-to-the-words",
        [(f"{_UA10}/src/wallet/pool/recover.rs", "if p.second().is_some() != (kind > 4) {", "if kind == 0 {")],
        _ua10("zpool_second", "second_withdraw_built_and_read"),
        "kind 3 with a second auditor",
    ),
    (
        "cs-copy-outside-the-statement",
        [
            (
                f"{_UA10}/src/facade/zether_pool/typed.rs",
                """let credit = joined(get(f, "credit")?, a, &["cWa2"])?;""",
                """let mut credit = joined(get(f, "credit")?, a, &["cWa2"])?;
    credit["cWa2"] = credit["cW"].clone();""",
            )
        ],
        _ua10("zpool_second", "second_hidden_statement_of_the_rows"),
        "left == right",
    ),
    (
        "cs-copy-outside-the-taxed-statement",
        [
            (
                f"{_UA10}/src/facade/zether_pool/typed.rs",
                """let net = joined(get(&credit, "net")?, a, &["cA2"])?;""",
                """let mut net = joined(get(&credit, "net")?, a, &["cA2"])?;
    net["cA2"] = net["c"].clone();""",
            )
        ],
        _ua10("zpool_second", "second_tax_statement_of_the_rows"),
        "left == right",
    ),
    (
        "a-leg-without-a-copy-reaches-the-key",
        [(_STATE, "                aud2_state::copy_on(&r, v)?;\n", "")],
        _built,
        "left: (Some(Argument), 1)",
    ),
    (
        "the-as-given-mark-dropped",
        [(_FACADE, "            location_as_given: r.second.pool(),", "            location_as_given: false,")],
        _payout,
        "another token: whose word it is",
    ),
    (
        "the-members-as-given-mark-dropped",
        [
            (
                _FACADE,
                "        token: p.token(),\n        location_as_given: r.second.pool(),",
                "        token: p.token(),\n        location_as_given: false,",
            )
        ],
        _payout,
        "another token: whose word it is",
    ),
    (
        "a-payee-named-twice-reaches-the-key",
        [(_FACADE, "            || distinct.len() != p.payees.len()\n", "")],
        _refuses,
        "a payee named twice: the key unused",
    ),
    (
        "the-count-of-payees-reaches-the-key",
        [(_FACADE, "if !(1..=MAX_RECIPIENTS).contains(&p.payees.len())", "if p.payees.len() > 99")],
        _refuses,
        "no payee: the key unused",
    ),
    (
        "the-fees-sum-reaches-the-key",
        [(_FACADE, "            || u64::try_from(fees).is_err()\n", "")],
        _refuses,
        "fees whose sum is no amount: the key unused",
    ),
    (
        "a-relayed-payment-sent-directly",
        [(_FACADE, "    if !built {\n", "    if !built && tys.is_empty() {\n")],
        _ua10("ztax_second", "second_binding_and_entries"),
        "bound to an envelope",
    ),
    (
        "a-spends-words-beside-another-kind",
        [(f"{_UA10}/src/wallet/pool/recover.rs", "Ok(Some(s)) if kind == 5 &&", "Ok(Some(s)) if kind != 0 &&")],
        _payout,
        "kind 3 with the words",
    ),
    (
        "a-spends-words-of-another-form",
        [(f"{_UA10}/src/wallet/pool/recover.rs", " && s.form == Form::PoolWithdraw =>", " =>")],
        _payout,
        "kind 5 of another form",
    ),
    (
        "two-of-the-three-words-taken-for-none",
        [(f"{_UA10}/src/facade/zether_pool/cmd.rs", "SECOND.iter().any(|k|", "SECOND.iter().all(|k|")],
        _payout,
        "a word not supplied",
    ),
    (
        "a-spend-says-nothing-of-its-second-auditor",
        [(f"{_UA10}/src/wallet/pool/recover.rs", "second: s.auditor()?,", "second: s.auditor()?.filter(|_| false),")],
        _payout,
        "who the payer named",
    ),
    (
        "a-sent-payment-says-nothing-of-its-second-auditor",
        [(_STATE, "        second: p.second,\n", "        second: None,\n")],
        _ua10("ztax_second", "second_tax_built_and_read"),
        "who it named",
    ),
    (
        "the-disclosures-as-given-mark-dropped",
        [(_FACADE, "location_as_given: pool,", "location_as_given: false && pool,")],
        _payout,
        "whose word the opening's is",
    ),
    (
        "a-taxed-payment-with-a-second-auditor-passed-over",
        [("clients/scaas-sdk/src/confidential/zether_tax_sent.rs", "Some(Form::Taxed) => {}", "Some(Form::Taxed) => return Ok(None),")],
        _sent,
        "with a second auditor",
    ),
]
