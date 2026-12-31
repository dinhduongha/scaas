# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task P13: the readers of a PQZ payment with a second auditor in `ua-rs` (SAU-0038, SAU-0040, SAU-0042)."""

_UA13 = "clients/ua-rs"
_HANDLE13 = f"{_UA13}/src/pqz3k/handle/second.rs"
_READ13 = f"{_UA13}/src/facade/pqz/second_read.rs"
_PROOF13 = f"{_UA13}/src/facade/pqz/second_rebuild.rs"
_SENT13 = f"{_UA13}/src/facade/pqz/second_sent.rs"
_OPEN13 = f"{_UA13}/src/facade/pqz/second_disclose.rs"
_LEFT13 = f"{_UA13}/src/facade/pqz/tax_rebuild.rs"


def _ua13(file, name):
    """One test of ua-rs, by its name in one file."""
    return f"cd {_UA13} && {CAPPED}cargo test --locked -j 2 --features vectors --test {file} -- --exact {name}"


_opening = _ua13("pqz_second_read", "c_reads_an_opening_token_by_its_kem_key_alone")
_registry = _ua13("pqz_second_read", "c_reads_every_leg_with_its_registry_key")
_alone = _ua13("pqz_second_read", "each_condition_is_refused_alone")
_left = _ua13("pqz_second_build", "every_reader_takes_what_the_builder_left")
_proof = _ua13("pqz_second_build", "c_reads_a_token_whose_verifier_signs_only_by_the_proof")
_every = _ua13("pqz_second_build", "every_party_opens_its_leg")

TASKS["P13"] = [
    (
        "the-states-copy-left-out-of-cs-check",
        [
            (
                _HANDLE13,
                "let s = self.second_stored(at, &e, keys, Role::Second, SecondGroup::Payment)?;",
                "let mut s = self.second_stored(at, &e, keys, Role::Second, SecondGroup::Payment)?;\n        s.auditor = None;",
            )
        ],
        _opening,
        "leg A1",
    ),
    (
        "a-state-word-of-the-statement-from-the-source",
        [(_PROOF13, "(true, Some(l)) => (l.fee.fee,", "(true, Some(l)) => (s.fee,")],
        _proof,
        "kc.read_second_auditor(&more, &c)",
    ),
    (
        "a-blob-trusted-by-its-own-reference",
        [(_HANDLE13, "[main, _] if blob == Some(&main) =>", "[_, _] if blob.is_some() =>")],
        _opening,
        "a blob the reference's entry does not name",
    ),
    (
        "the-built-label-for-the-payees-opening",
        [
            (
                _HANDLE13,
                "op::check_recipient_aud2(ok, c, own)",
                "op::check_recipient(ok, c).map(|d| d.map(|d| (d, own.key_version != 0)))",
            )
        ],
        _opening,
        "leg A0",
    ),
    (
        "the-built-label-for-the-fee-payees-opening",
        [(_HANDLE13, "            StoredSecond::Named\n", "            StoredSecond::No\n")],
        _left,
        "leg 2 is skipped",
    ),
    (
        "cs-key-before-the-record-check",
        [
            (
                _READ13,
                """        let e = self.registry_entry(at, c)?;
        self.second_read(at, &e)
""",
                """        self.with_sk(|_, _| Ok(()))?;
        let e = self.registry_entry(at, c)?;
        self.second_read(at, &e)
""",
            )
        ],
        _registry,
        "the key unused",
    ),
    (
        "the-excepted-class-without-its-proof",
        [(_PROOF13, "Ok(holds.then_some((key, e)))", "Ok((holds || !s.proof.is_empty()).then_some((key, e)))")],
        _proof,
        "another proof",
    ),
    (
        "an-unparsable-credit-skipped",
        [
            (
                _HANDLE13,
                "        let e = c.at.entry().map_err(Refused::Wallet)?;\n",
                """        let Ok(e) = c.at.entry() else {
            let content = entry_hash(c.index, &c.slot, Some(c.at.code));
            return Ok(SecondChecked {
                outcome: self.outcome(c.at.token, c.index, content, c.reads, None),
                leg: 0,
                named: PqzSecondNamed {
                    second_auditor: c.at.second_auditor,
                    state_copy: false,
                    pay_id: c.at.pay_id,
                    landed_block: 0,
                },
                second_reads: None,
                other: None,
                reference: None,
            });
        };
""",
            )
        ],
        _opening,
        "leg A0",
    ),
    (
        "an-entry-c-does-not-list",
        [(_READ13, "            || self.list_word != Some(self.entry_ref)\n", "")],
        _alone,
        "the list",
    ),
    (
        "an-origin-of-another-reference",
        [(_READ13, "(named == self.entry_ref)", "(named != [0; 32])")],
        _alone,
        "another reference",
    ),
    (
        "the-states-auditor-not-the-landings",
        [
            (
                _READ13,
                "if self.state_auditor(&e)? != Some(a.ua) || !e.legs.iter().all(its) {",
                "if !e.legs.iter().all(its) {",
            )
        ],
        _registry,
        "no auditor named",
    ),
    (
        "a-groups-audited-credit-on-loose-reads",
        [
            (
                _HANDLE13,
                "if self.group && e.words.state_copy && !(c.reads.finalized && c.reads.strict_majority) {",
                "if self.group && e.words.state_copy && !c.reads.finalized {",
            )
        ],
        _left,
        "the token's auditor true",
    ),
    (
        "auditor-keys-of-another-version",
        [(_HANDLE13, "(_, Some(k)) if k.version != c.key_version => {", "(_, Some(k)) if k.version == u64::MAX => {")],
        _opening,
        "its version",
    ),
    (
        "the-payers-part-under-the-legs-u",
        [
            (
                _SENT13,
                "let u = e.pu_f.or_else(|| e.legs.first().map(|l| l.pu));",
                "let u = e.legs.first().map(|l| l.pu).or(e.pu_f);",
            )
        ],
        _left,
        "Wallet(Argument)",
    ),
    (
        "a-predecessor-that-is-not-its-entrys-blob",
        [(_LEFT13, "let same = at.code == p.code && TokenModes", "let same = TokenModes")],
        _proof,
        "a predecessor that is not its entry's blob",
    ),
    (
        "a-leg-opened-under-another-version",
        [(_OPEN13, "if (l.ua, l.own.key_version) != (me.ua, me.version) {", "if l.ua != me.ua {")],
        _every,
        "another version",
    ),
    (
        "the-payers-opening-of-a-leg-not-under-that-key",
        [(_OPEN13, "if !bool::from(c.0.u[..].ct_eq(u) & v_eq) {", "if !bool::from(c.0.u[..].ct_eq(u)) {")],
        _every,
        "another leg's key",
    ),
    (
        "cs-opening-under-the-built-identifier",
        [(_OPEN13, "(Form::DiscloseAuditor2, PQZL_AUD2_ID, l.second", "(Form::DiscloseAuditor2, PQZL_ID, l.second")],
        _every,
        "kind 3",
    ),
]
