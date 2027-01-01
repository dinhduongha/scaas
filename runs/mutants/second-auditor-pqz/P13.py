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
        "a-legs-keys-of-another-version",
        [
            (
                _HANDLE13,
                "_ => of_version(of_legs[i], l.own.key_version)?,",
                "_ => of_version(of_legs[i], of_legs[i].map_or(0, |k| k.version))?,",
            )
        ],
        _opening,
        "the payee's of another version",
    ),
    (
        "cs-keys-of-another-version",
        [
            (
                _HANDLE13,
                "_ => of_version(keys.second_auditor, c.key_version)?,",
                "_ => of_version(keys.second_auditor, keys.second_auditor.map_or(0, |k| k.version))?,",
            )
        ],
        _opening,
        "wrong keys 0",
    ),
    (
        "one-key-given-for-two-readers",
        [(_HANDLE13, "if pks.len() != given {", "if pks.len() > given {")],
        _opening,
        "wrong keys 2",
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
        [
            (
                _OPEN13,
                "PQZL_ID, l.auditor, l.window),\n            SECOND_AUDITOR_KIND => (Form::DiscloseAuditor2, PQZL_AUD2_ID,",
                "PQZL_ID, l.auditor, l.window),\n            SECOND_AUDITOR_KIND => (Form::DiscloseAuditor2, PQZL_ID,",
            )
        ],
        _every,
        "kind 3",
    ),
]

# The readers without C, whose keys have a version too (P13v): with another one's a good credit is a skip or unreadable.
_TAX13 = f"{_UA13}/src/pqz3k/handle/tax.rs"
_taxread = _ua13("tax_build", "reading::tax_credit_not_checked_is_no_skip")
_credit = _ua13("pqz3k", "handle::roll::auditor_of_the_entry")
_audited = _ua13("pqz_pool_link", "sink::audited_credit_of_an_account_read")

TASKS["P13v"] = [
    (
        "the-other-partys-keys-of-any-version",
        [(_TAX13, "if main.is_some() && other.map(|l| l.version) != c.other.map(|o| o.version) {", "if main.is_some() && other.is_none() {")],
        _taxread,
        "the other party's rotated key",
    ),
    (
        "a-taxed-legs-keys-of-any-version",
        [(_TAX13, ".any(|(l, k)| l.version != k.version)", ".any(|(l, k)| l.version != k.version && l.pk.is_empty())")],
        _taxread,
        "right: Some(Input",
    ),
    (
        "an-entrys-recipient-of-any-version",
        [(f"{_UA13}/src/pqz3k/handle/audit.rs", "if to.version != blob.kv[0] {", "if to.version != blob.kv[0] && code.is_empty() {")],
        _audited,
        "right: Err(Input",
    ),
    (
        "an-entrys-auditor-of-any-version",
        [(f"{_UA13}/src/pqz3k/handle.rs", "if blob.kv.get(1) != Some(&version) {", "if blob.kv.get(1) != Some(&version) && a.pk.is_empty() {")],
        _credit,
        "right: Some(Input",
    ),
    (
        "the-js-references-auditor-of-any-version",
        [("clients/clientkeys/src/pqzopen.js", 'if (intOf(credit.auditor.version, "auditor.version") !== b.kv[1])', 'if (intOf(credit.auditor.version, "auditor.version") < 0)')],
        "cd clients/clientkeys && node --test test/pqz-three-keys.test.js",
        "ua-rs NOT_CHECKED",
    ),
]

# The pool's payouts with C (P13p): their readers, the recovery's lines and the SDK's scan.
_POOL13 = f"{_UA13}/src/facade/pqz_pool"
_PAGES13 = "clients/scaas-sdk/src/confidential/pqz_pool/pages.rs"


def _sdk13(name):
    """One test of the SDK's pool scan with C."""
    test = f"confidential::pqz_pool::second::{name}"
    return f"cd clients/scaas-sdk && {CAPPED}cargo test --locked -j 2 --features pqz,pqz-set-n2304-kmax4096,vectors --lib -- --exact {test}"


_restored = _ua13("pqz_pool_second", "a_restored_wallet_follows_its_spends_with_c")
_taxed = _ua13("pqz_pool_second", "taxed_payouts_with_c_prove_and_are_read_back")
_refused = _ua13("pqz_pool_second", "a_payout_with_c_is_refused_before_anything_is_built")
_spender = _ua13("pqz_pool_second", "c_reads_a_payout_of_a_token_whose_verifier_signs_only_by_the_proof")
_steps = _sdk13("a_step_a_with_c_is_followed_to_its_step_b")
_merged = _sdk13("a_merged_payout_with_c_is_read_from_its_blob")
_reads = _sdk13("payer_and_non_payer_make_the_same_reads_of_a_payout_with_c")
_lies = _sdk13("words_of_another_payout_are_refused")
_merged_open = _sdk13("the_auditor_reads_a_merged_payout_with_c_by_its_opening")
_legs_open = _sdk13("the_auditor_reads_every_leg_of_a_taxed_payout_with_c")
_AUDIT13 = "clients/scaas-sdk/src/confidential/pqz_pool/audit.rs"

TASKS["P13p"] = [
    (
        "a-merged-payout-with-words-of-the-other-kind",
        [(f"{_POOL13}/recover.rs", ".is_none_or(|p| p.keys.second().is_some() == second);", ".is_none_or(|_| true);")],
        _restored,
        "words without C",
    ),
    (
        "a-kind-of-a-later-release",
        [(f"{_POOL13}/recover.rs", "(1..=5).contains(&self.kind)", "(1..=6).contains(&self.kind)")],
        _restored,
        "a kind of a later release",
    ),
    (
        "cs-copy-not-encrypted-again",
        [
            (
                f"{_POOL13}/tax_read.rs",
                "            same &= at(p, pks.len() - 1)? == (amount, true);\n",
                "            at(p, pks.len() - 1)?;\n",
            )
        ],
        _taxed,
        "C's copy",
    ),
    (
        "c-a-party-of-the-payout",
        [
            (
                f"{_POOL13}/prove.rs",
                "    if *ua == [0; 32] || parties.contains(&Some(*ua)) {",
                "    if *ua == [0; 32] || parties.is_empty() {",
            )
        ],
        _refused,
        "the payee",
    ),
    (
        "the-pools-excepted-class-without-its-proof",
        [
            (
                f"{_POOL13}/second_proven.rs",
                "            Err(Error::Argument) => Ok(false),\n",
                "            Err(Error::Argument) => Ok(!s.proof.is_empty()),\n",
            )
        ],
        _spender,
        "another proof",
    ),
    (
        "the-step-a-record-left-to-the-built-page",
        [(_PAGES13, "                        s.stepA = w.stepA;\n", "")],
        _steps,
        "assertion `left == right` failed",
    ),
    (
        "a-landing-not-followed",
        [(_PAGES13, "const EVENTS: u8 = SECOND_TAXED_STEP_B;", "const EVENTS: u8 = SECOND_STEP_B - 1;")],
        _steps,
        "PoolReleaseUnsupported",
    ),
    (
        "cs-key-left-out-of-the-read-set",
        [
            (
                _PAGES13,
                "            keys: stored.keys().collect(),",
                "            keys: stored.legs.iter().copied().collect(),",
            )
        ],
        _merged,
        "Some([125",
    ),
    (
        "the-second-page-asked-for-no-spend-with-c",
        [
            (
                _PAGES13,
                "if l.iter().any(|s| s.nullifier.kind == KIND_SECOND_STEP_A) {",
                "if !l.is_empty() {",
            )
        ],
        _reads,
        "assertion failed",
    ),
    (
        "a-reference-of-another-blob",
        [(_PAGES13, "if of.blob != blob_ || of.secondAuditorUA.0 != ua {", "if of.secondAuditorUA.0 != ua {")],
        _lies,
        "another blob",
    ),
    (
        "a-payout-to-another-c-than-its-step-as",
        [(_PAGES13, "                if !same {", "                if !same && made.is_none() {")],
        _lies,
        "another C",
    ),
    (
        "the-payees-keys-for-cs",
        [
            (_AUDIT13, "        payee: legs.first().copied(),\n", "        payee: Some(*second),\n"),
            (_AUDIT13, "        second_auditor: Some(*second),\n", "        second_auditor: legs.first().copied(),\n"),
        ],
        _merged_open,
        "s.amount == want",
    ),
    # a taxed group's amounts are the auditor's own copies': another leg's keys change whether its account reads it
    (
        "the-auditors-keys-for-cs",
        [(_AUDIT13, "let both = [(ua, version), second];", "let both = [second, (ua, version)];")],
        _legs_open,
        "an `Err` value: Internal",
    ),
    (
        "the-auditors-keys-for-the-payees",
        [(_AUDIT13, "        payee: legs.first().copied(),\n", "        payee: Some(*auditor),\n")],
        _legs_open,
        "an `Err` value: Internal",
    ),
    (
        "the-payees-and-the-tax-accounts-keys-swapped",
        [
            (_AUDIT13, "        payee: legs.first().copied(),\n", "        payee: legs.get(1).copied(),\n"),
            (_AUDIT13, "        tax_account: legs.get(1).copied(),\n", "        tax_account: legs.first().copied(),\n"),
        ],
        _legs_open,
        "s.amount == want",
    ),
    (
        "cs-read-not-shown",
        [(_AUDIT13, "                second_reads = second_reads.or(a.second_reads);\n", "")],
        _legs_open,
        "assertion `left == right` failed",
    ),
    (
        "the-tax-accounts-leg-for-the-fee-payees",
        [(_AUDIT13, "                fee_payee: of(2),\n", "                fee_payee: of(1),\n")],
        _legs_open,
        "s.amount == want",
    ),
]
