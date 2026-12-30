# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A11b: the holder check of a taxed credit, for a recipient and for the auditor, and the sender's own reads."""

_TAX = f"{PC}/ffi/src/tax.rs"
_ONE = "recipient_check_refuses"
_GIVEN = "a_ciphertext_the_seed_does_not_give_is_refused"


def _read(name, old, new, test, text):
    return (name, [(_TAX, old, new)], ffi("tax_read", test), text)


TASKS["A11b"] = [
    _read(
        "u-not-compared",
        "e.groups[0].u[..] != self.u[..]",
        "false && e.groups[0].u[..] != self.u[..]",
        _GIVEN,
        "a u the seed does not give",
    ),
    _read(
        "v-not-compared",
        "own: digits(l.v, &e.v[i]),",
        "own: digits(&e.v[i], &e.v[i]),",
        "each_reader_reads_its_own",
        "false false: 0",
    ),
    _read(
        "copy-not-compared",
        "!audited || self.copy == self.own",
        "!audited || self.copy == self.copy",
        _GIVEN,
        "another amount than the auditor's copy",
    ),
    _read(
        "auditor-opening-not-compared",
        "self.own.filter(|_| self.opening && self.auditor)",
        "self.own.filter(|_| self.opening)",
        _ONE,
        "the auditor's KEM key one byte short",
    ),
    _read(
        "auditor-reports-no-one",
        "recipient_reads: x.copy.is_some() && x.opening && x.own == x.copy,",
        "recipient_reads: x.copy.is_some(),",
        "auditor_check_refuses",
        "the tax account's v",
    ),
    _read(
        "auditor-ignores-the-opening",
        "recipient_reads: x.copy.is_some() && x.opening && x.own == x.copy,",
        "recipient_reads: x.copy.is_some() && x.own == x.copy,",
        "auditor_check_refuses",
        "the tax account's opening",
    ),
    _read(
        "auditor-ignores-the-v",
        "recipient_reads: x.copy.is_some() && x.opening && x.own == x.copy,",
        "recipient_reads: x.copy.is_some() && x.opening,",
        _GIVEN,
        "the auditor says who",
    ),
    _read(
        "own-read-from-another-key",
        "let legs = [leg(self.payee, pk_payee), leg(self.tax_account, pk_tax)];",
        "let legs = [leg(self.payee, pk_payee), leg(self.tax_account, pk_payee)];",
        "the_sender_reads_its_own",
        "the control",
    ),
    _read(
        "own-opening-not-compared",
        "self.own.filter(|_| self.opening && self.auditor)",
        "self.own.filter(|_| self.auditor)",
        _GIVEN,
        "other coins",
    ),
    _read(
        "auditors-own-opening-not-compared",
        "    if !legs.iter().all(|x| x.auditor) {",
        "    if false {",
        _GIVEN,
        "other coins, the auditor's",
    ),
    (
        "own-envelope-of-any-head",
        [(f"{PC}/ffi/src/opening.rs", "bytes.strip_prefix(&head[..])", "bytes.get(head.len()..)")],
        ffi("tax_read", "the_sender_reads_its_own"),
        "byte 0",
    ),
    (
        "a-fault-is-a-skip",
        [
            (
                _TAX,
                "let Some(legs) = c.verify(g, &seed)? else {\n        return Ok(None);\n    };\n    let x",
                "let Some(legs) = c.verify(g, &seed).ok().flatten() else {\n        return Ok(None);\n    };\n    let x",
            )
        ],
        ffi("tax_fault", "tax_faults_and_freed_secrets"),
        "the recipient, no worker: true",
    ),
    (
        "an-auditors-fault-is-unreadable",
        [
            (
                _TAX,
                "let Some(legs) = c.verify(g, &seed)? else {\n        return Ok(None);\n    };\n    if !legs",
                "let Some(legs) = c.verify(g, &seed).ok().flatten() else {\n        return Ok(None);\n    };\n    if !legs",
            )
        ],
        ffi("tax_fault", "tax_faults_and_freed_secrets"),
        "the auditor, no worker: true",
    ),
]
