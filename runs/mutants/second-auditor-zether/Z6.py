# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z6: the transfer with a second auditor: SAU-0004's order, SAU-0031's binding and envelope, the largest number of payees."""

_T6 = "test/zether/ZetherSecondAuditor.t.sol"
_G6 = "test/zether/ZetherSecondAuditorGasLimit.t.sol"

_mode6 = forge(_T6, "test_everyMode")
_party6 = forge(_T6, "test_cIsAParty_refused")
_listed6 = forge(_T6, "test_listedAuditorAsC")
_field6 = forge(_T6, "test_fields_refused")
_one6 = forge(_T6, "test_onePayee_noDecoyFee")
_twin6 = forge(_T6, "test_twinRefusals")
_direct6 = forge(_T6, "test_direct_changedField_refused")
_signed6 = forge(_T6, "test_signedEntry_andItsFields")
_slots6 = forge(_T6, "test_writtenSlots")
_ERR = "Error != expected error"
_BADSIG = "MetaTxBadSignature()] test_signedEntry_andItsFields"  # the payment itself, signed over the field
_choice6 = forge(_T6, "test_auditorChoice_refused")
_reg6 = forge("test/zether/ZetherSecondAuditorTaxed.t.sol", "test_transfer_regulatedHooks")
_self6 = forge("test/zether/ZetherTax.t.sol", "test_beneficiaryTokenItself_everyEntry")


def _hooks(file, block):
    """The hooks of one body, a block that is there once: the mutant that leaves `line` out."""
    return lambda line: [(file, block, block.replace(line, "", 1))]


def _hash6(word):
    return _s5(f"                {word},\n", "                bytes32(0),\n")


_hook6 = _hooks(
    f"{_EVM}/ZetherLayer.sol",
    """        _regZetherSender(t.yFrom);
        _regName(t.beneficiaryUA);
        _requireBeneficiary(t.beneficiaryUA);
        ZetherLib.Paid memory f;
        (entryRef, f) = abi.decode(
            _lib(
                address(ZetherSecondAuditorLib),
""",
)

TASKS["Z6"] = [
    ("payer-not-asked", _hook6("        _regZetherSender(t.yFrom);\n"), _reg6, "test_transfer_regulatedHooks"),
    ("beneficiary-frozen", _hook6("        _regName(t.beneficiaryUA);\n"), _reg6, "test_transfer_regulatedHooks"),
    (
        "beneficiary-any",
        _hook6("        _requireBeneficiary(t.beneficiaryUA);\n"),
        _self6,
        "test_beneficiaryTokenItself_everyEntry",
    ),
    (
        "auditor-named-not-the-copies",
        _s5("ZetherLib._auditorOn(c, off, m, a.auditorUA, a.auditorCheck)", "ZetherLib._auditorPoint(c, off, m)"),
        _choice6,
        _ERR,
    ),
    ("c-the-payer", _s5("        _notParty(a.secondAuditorUA, ZetherTypes.UA.unwrap(pp.from));\n", ""), _party6, _ERR),
    (
        "c-a-payee",
        _s5("            _notParty(a.secondAuditorUA, ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.legs[j].yTo)));\n", ""),
        _party6,
        _ERR,
    ),
    (
        "c-the-states-auditor",
        _s5("        if (off != m) _notParty(a.secondAuditorUA, a.auditorUA);\n", ""),
        _party6,
        _ERR,
    ),
    (
        "c-the-shared-auditor-refused-without-its-copies",
        _s5(
            "if (off != m) _notParty(a.secondAuditorUA, a.auditorUA);",
            "if (s.auditorKey.length != 0) _notParty(a.secondAuditorUA, ZetherTypes.UA.unwrap(ZetherTypes.toUA(s.auditorKey)));",
        ),
        _listed6,
        "SecondAuditorAsParty",
    ),
    (
        "no-c",
        _s5("        if (secondAuditorUA == 0) revert IZetherSecondAuditor.SecondAuditorRequired();\n", ""),
        _party6,
        _ERR,
    ),
    (
        "list-not-read-for-the-key",
        _s5("        k = s.listedAuditors[secondAuditorUA].key;\n", ""),
        _listed6,
        "SecondAuditorKeyMissing",
    ),
    (
        "shared-key-for-any-c",
        _s5("k.length == 0 || ZetherTypes.UA.unwrap(ZetherTypes.toUA(k)) != secondAuditorUA", "k.length == 0"),
        _party6,
        _ERR,
    ),
    ("auditor-choice-not-checked", _s5("        ZetherAuditorLib.select(s, c, a.auditorUA);\n", ""), _choice6, _ERR),
    (
        "assignment-not-checked",
        _s5(
            "if (a.auditorCheck == ZetherAuditorLib.CHECK_SENDER) ZetherAuditorLib.requireAssigned(s, a.auditorUA, from);",
            "",
        ),
        forge(_T6, "test_assignmentFlag"),
        "ProofRejected() != AuditorNotAssigned",
    ),
    (
        "record-mode-any",
        _s5(
            "            a.recordMode > MODE_BUNDLE\n                || (a.recordMode == MODE_BUNDLE && c.disclosureMode == ZetherTypes.DisclosureMode.COMPACT)",
            "            a.recordMode == MODE_BUNDLE && c.disclosureMode == ZetherTypes.DisclosureMode.COMPACT",
        ),
        _field6,
        _ERR,
    ),
    (
        "full-record-on-a-compact-token",
        _s5(
            "            a.recordMode > MODE_BUNDLE\n                || (a.recordMode == MODE_BUNDLE && c.disclosureMode == ZetherTypes.DisclosureMode.COMPACT)",
            "            a.recordMode > MODE_BUNDLE",
        ),
        _mode6,
        _ERR,
    ),
    (
        "copies-counted-by-nobody",
        _s5("        if (a.cAud2.length != m) revert IZetherToken.BadPayload(a.cAud2.length);\n", ""),
        _field6,
        _ERR,
    ),
    (
        "memo-of-the-other-mode",
        _s5(
            "if (t.sealedMemo.length != (a.recordMode == MODE_HASH ? 1 + 40 * m : 0))",
            "if (a.recordMode == MODE_HASH && t.sealedMemo.length != 1 + 40 * m)",
        ),
        _field6,
        _ERR,
    ),
    (
        "fee-sum-unbounded",
        _s5(
            "        if (pp.fee >= ZetherLib.VALUE_BOUND) revert IZetherToken.AmountOutOfRange(pp.fee, ZetherLib.VALUE_BOUND);\n",
            "",
        ),
        _field6,
        _ERR,
    ),
    ("deadline-word-unbounded", _s5("        _deadline(t.validUntilBlock);\n", ""), _field6, _ERR),
    ("salt-not-in-the-statement", _s5("        pp.salt = t.salt;\n", ""), _direct6, "did not revert as expected"),
    (
        "the-shared-auditors-key-for-c",
        _s5("bytes memory yC = _key(s, c.registry, a.secondAuditorUA);", "bytes memory yC = s.auditorKey;"),
        _direct6,
        "test_direct_changedField_refused",
    ),
    ("decoy-fee-unbounded", _s5(" || pp.decoyFee >= ZetherLib.VALUE_BOUND", ""), _field6, _ERR),
    ("one-payee-with-a-decoy-fee", _s5(" || (m == 1 && pp.decoyFee != 0)", ""), _one6, _ERR),
    (
        "one-payee-under-the-floor",
        _s5("uint256 min = m == 1 ? 0 : c.minDecoyFee;", "uint256 min = c.minDecoyFee;"),
        _one6,
        "test_onePayee_noDecoyFee",
    ),
    (
        "full-mode-without-the-copies",
        _s5(
            "ZetherLib._auditorOn(c, off, m, a.auditorUA, a.auditorCheck)",
            "off == m ? new bytes(128) : ZetherLib._auditorOn(c, off, m, a.auditorUA, a.auditorCheck)",
        ),
        _mode6,
        _ERR,
    ),
    ("auditor-a-payee", _s5("        ZetherLib._noAuditorParty(ya, pp.from, pp.to);\n", ""), _twin6, _ERR),
    (
        "direct-binding-without-the-auditor",
        _s5("abi.encode(TAG_AUDITOR2, auditorUA, auditorCheck)", "abi.encode(TAG_AUDITOR2, auditorCheck)"),
        forge(_T6, "test_binding_names"),
        "test_binding_names",
    ),
    (
        "direct-binding-without-the-flag",
        _s5("abi.encode(TAG_AUDITOR2, auditorUA, auditorCheck)", "abi.encode(TAG_AUDITOR2, auditorUA)"),
        _direct6,
        "did not revert as expected",
    ),
    (
        "reference-not-in-the-statement",
        _s5(
            "            a.payId,\n            abi.encode(t.yFrom),\n",
            "            bytes32(0),\n            abi.encode(t.yFrom),\n",
        ),
        _direct6,
        "test_direct_changedField_refused",
    ),
    ("envelope-without-c", _hash6("a.secondAuditorUA"), _signed6, _BADSIG),
    ("envelope-without-the-reference", _hash6("a.payId"), _signed6, _BADSIG),
    ("envelope-without-the-states-auditor", _hash6("a.auditorUA"), _signed6, _BADSIG),
    (
        "envelope-without-the-flag",
        _hash6("a.auditorCheck"),
        _signed6,
        "next call did not revert as expected] test_signedEntry_andItsFields",
    ),
    ("envelope-without-the-record-mode", _hash6("a.recordMode"), _signed6, _ERR),
    ("reference-not-stored", _s5("        _storePayId(entryRef, a.payId);\n", ""), _mode6, "test_everyMode"),
    (
        "state-copy-always",
        _s5("_name(entryRef, a.secondAuditorUA, audited,", "_name(entryRef, a.secondAuditorUA, true,"),
        _mode6,
        "test_everyMode",
    ),
    (
        "a-word-of-its-own-more",
        _s5(
            "        _storePayId(entryRef, a.payId);\n",
            "        _storePayId(entryRef, a.payId);\n        s.secondAuditorTaxRecords[entryRef].taxClass = 1;\n",
        ),
        _slots6,
        "and nothing else than the twin's",
    ),
    (
        "index-word-missing-for-a-leg",
        [
            (
                f"{_EVM}/ZetherLib.sol",
                "for (uint256 j; j < to.length; ++j) {\n            _creditRef(",
                "for (uint256 j; j + 1 < to.length; ++j) {\n            _creditRef(",
            )
        ],
        _mode6,
        "test_everyMode",
    ),
    (
        "the-chains-cap-ignored",
        [(f"{SRC}/aud2.rs", "            self.tx_gas_cap,\n", "            None,\n")],
        zp("aud2_transfer", "aud2_the_chains_cap"),
        "FAILED",
    ),
    (
        "the-chains-cap-fixed",
        [(f"{SRC}/aud2.rs", "            self.tx_gas_cap,\n", "            Some(1 << 24),\n")],
        zp("aud2_transfer", "aud2_the_chains_cap"),
        "FAILED",
    ),
    (
        "the-caps-margin-dropped",
        [(f"{SRC}/zether.rs", "    cap / 100\n", "    cap / 100_000\n")],
        zp("aud2_transfer", "aud2_the_chains_cap"),
        "FAILED",
    ),
    (
        "a-gas-row-too-low",
        [(f"{SRC}/aud2.rs", "17_049_661", "15_917_971 + 1")],
        zp("aud2_transfer", "aud2_the_chains_cap"),
        "FAILED",
    ),
    (
        "the-built-rows-in-place-of-its-own",
        [(f"{SRC}/zether.rs", "let row = if second {", "let row = if second && n == 0 {")],
        zp("aud2_transfer", "aud2_the_chains_cap"),
        "FAILED",
    ),
    (
        "the-signers-gas-left-out",
        [
            (
                f"{SRC}/zether.rs",
                "if relayed { signer_gas } else { 0 }",
                "if relayed { signer_gas / signer_gas.max(1) } else { 0 }",
            )
        ],
        zp("aud2_transfer", "aud2_the_chains_cap"),
        "FAILED",
    ),
    (
        "a-decoy-legs-gas-left-out",
        [(f"{SRC}/zether.rs", ".checked_mul(DECOY_LEG_GAS)", ".checked_mul(0)")],
        zp("aud2_transfer", "aud2_the_chains_cap"),
        "FAILED",
    ),
    (
        "the-provers-count-apart",
        [
            (
                f"{SRC}/zether.rs",
                "recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {",
                "recipients.is_empty() || recipients.len() > MAX_RECIPIENTS + 1 {",
            )
        ],
        zp("aud2_transfer", "aud2_builder_refusals"),
        "FAILED",
    ),
    (
        "the-decoders-count-apart",
        [(f"{SRC}/aud2.rs", "m > MAX_RECIPIENTS as u64", "m > MAX_RECIPIENTS as u64 + 1")],
        zp("aud2_transfer", "aud2_the_chains_cap"),
        "FAILED",
    ),
    (
        "the-verifiers-count-apart",
        [
            (
                f"{SRC}/zether.rs",
                "self.legs.is_empty() || self.legs.len() > MAX_RECIPIENTS",
                "self.legs.is_empty() || self.legs.len() > MAX_RECIPIENTS + 1",
            )
        ],
        zp("aud2_transfer", "aud2_the_chains_cap"),
        "FAILED",
    ),
    (
        "the-built-transfers-cap-ignored",
        [(f"{SRC}/zether.rs", ".filter(|_| !fits_cap(gas, tx_gas_cap))", ".filter(|_| false)")],
        zp("zether_proofs", "gas_cap_follows_the_chain"),
        "FAILED",
    ),
]
