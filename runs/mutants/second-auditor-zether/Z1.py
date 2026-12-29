# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z1: `Z_TX2` (SAU-0010, SAU-0011) and the opening of kind 4 (SAU-0050)."""

_opening = zp("aud2_transfer", "aud2_opening_commitments_absorbed")
_alone = zp("aud2_transfer", "aud2_negatives_alone")
_order = zp("aud2_transfer", "aud2_statement_and_transcript_order")
_trip = zp("aud2_transfer", "aud2_roundtrip")
_salt = zp("aud2_transfer", "aud2_salt_hedged")
_fold = zp("aud2_transfer", "aud2_fold_weights")
_domain = zp("aud2_transfer", "aud2_domain_negatives_alone")
_shared = "        if shared && name == \"E6''\" {\n"
_always = "        if (shared || true) && name == \"E6''\" {\n"


def _z(old, new):
    return [(f"{SRC}/zether.rs", old, new)]


def _a(old, new):
    return [(f"{SRC}/aud2.rs", old, new)]


TASKS["Z1"] = [
    ("opening-a1-not-absorbed", [(f"{SRC}/schnorr.rs", "    b.extend_from_slice(a1);\n    b.extend_from_slice(a2);\n", "    b.extend_from_slice(a2);\n")], _opening, "A1"),
    ("opening-a2-not-absorbed", [(f"{SRC}/schnorr.rs", "    b.extend_from_slice(a1);\n    b.extend_from_slice(a2);\n", "    b.extend_from_slice(a1);\n")], _opening, "A2"),
    (
        "opening-under-the-auditors-kind",
        [(f"{SRC}/schnorr.rs", "    verify_cp(&e, amount, OpeningKind::SecondAuditor, a1, a2, &z)\n", "    verify_cp(&e, amount, OpeningKind::Auditor, a1, a2, &z)\n")],
        zp("aud2_transfer", "aud2_opening"),
        "leg 0, both auditors",
    ),
    # the gate of ARCH-POS-0013: a default build would export a call that applies x_c to a caller's copy
    (
        "opening-pub-outside-hazmat",
        [
            (f"{SRC}/schnorr.rs", "hazmat_pub! {\n/// `SECOND_AUDITOR`", "/// `SECOND_AUDITOR`"),
            (f"{SRC}/schnorr.rs", "\nfn open_second_auditor<", "\npub fn open_second_auditor<"),
            (f"{SRC}/schnorr.rs", "OpeningKind::SecondAuditor, key, rng)\n}\n}\n", "OpeningKind::SecondAuditor, key, rng)\n}\n"),
        ],
        zp("call_with_key", "hazmat_helpers_are_not_pub"),
        "schnorr.rs: fn open_second_auditor",
    ),
    (
        "opening-of-any-key",
        [(f"{SRC}/schnorr.rs", "        if y_c.is_zero() || ua_of::<C>(y_c) != self.second_auditor {\n", "        if y_c.is_zero() {\n")],
        zp("aud2_transfer", "aud2_opening"),
        "another second auditor's word",
    ),
    (
        "copy-commitment-not-absorbed",
        [
            *_z("        commits.extend(cat::<C>(&aud2.get(j).into_iter().collect::<Vec<_>>()));\n", ""),
            *_a('    tr.absorb("sigma.commit", &p.commit_bytes_with(a_aud2));\n', '    tr.absorb("sigma.commit", &p.commit_bytes_with(&[]));\n'),
        ],
        _order,
        "the state after sigma.c",
    ),
    (
        "one-t-for-every-leg",
        _z("                .map(|j| derive_t::<C>(x, h, from_ua, &salt, j))\n", "                .map(|_| derive_t::<C>(x, h, from_ua, &salt, 0))\n"),
        _trip,
        "two legs share C_aud or D_aud",
    ),
    (
        "copy-line-dropped",
        _a('        line(\n            "E6\'\'",\n            j,\n            &[g, y_c, c_aud2[j], a_aud2[j]],\n            &[z_v, z_t, -c, -one],\n        );\n', "        let _ = y_c;\n"),
        _alone,
        "C_aud2 of another amount",
    ),
    (
        "randomness-line-skipped-without-the-copy",
        _a(
            '        line("E6\'", j, &[g, l.d_aud, lp.a_daud], &[z_t, -c, -one]);\n',
            '        if st.auditor_on() {\n            line("E6\'", j, &[g, l.d_aud, lp.a_daud], &[z_t, -c, -one]);\n        }\n',
        ),
        _alone,
        "D_aud of another t, no state's copy",
    ),
    ("second-key-may-be-the-auditors", _a("    if y_c == y_a {\n", "    if false && y_c == y_a {\n"), _alone, "Y_c = Y_a"),
    ("second-key-may-be-a-partys", _a("    if parties.contains(y_c) {\n", "    if false && parties.contains(y_c) {\n"), _alone, "Y_c is the sender's key"),
    ("second-copy-may-be-zero", _a("            if c.is_zero() {\n", "            if false && c.is_zero() {\n"), _alone, "C_aud2_0 = O"),
    ("legs-may-share-a-second-copy", _a("            if self.c_aud2[..j].contains(c) {\n", "            if false && self.c_aud2[..j].contains(c) {\n"), _alone, "one C_aud2 on two legs"),
    (
        "randomness-point-may-be-zero",
        _z("            if (self.auditor_on() || second) && l.d_aud.is_zero() {\n", "            if self.auditor_on() && l.d_aud.is_zero() {\n"),
        _alone,
        "D_aud_0 = O, no state's copy",
    ),
    ("negatives-from-seeds-of-their-own", [(f"{SRC}/aud2_fixtures.rs", "forge(g, &key(0), &p, edit, commitments, &mut rng(SEED))", "forge(g, &key(0), &p, edit, commitments, &mut rng(SEED + 1))")], _alone, "another seed than its control's"),
    # the decoder's refusals, each over a proof made for those bytes
    (
        "the-built-op-tag-read",
        [
            *_a("            .find(|m| op_tag_aud2(*m) == b[..32])\n", "            .find(|m| op_tag_aud2(*m) == b[..32] || m.op_tag() == b[..32])\n"),
            *_a("Header::decode_with(b, op_tag_aud2(mode), ", "Header::decode_with(b, b[..32].try_into().unwrap(), "),
        ],
        _domain,
        "the built op tag",
    ),
    ("the-built-id-read", _a("op_tag_aud2(mode), proof_system_id_aud2::<C>())?;", "op_tag_aud2(mode), b[32..64].try_into().unwrap())?;"), _domain, "the built proof system id"),
    ("a-longer-statement-read", _a("b.len() != Self::len_for(m as usize)", "b.len() < Self::len_for(m as usize)"), _domain, "32 bytes more"),
    ("free-auditor-commitment", _a("            line(NO_COPY, j, &[lp.a_aud], &[one]);\n", ""), _alone, "A_aud_0 without the state's auditor"),
    ("merged-check-with-a-free-auditor-commitment", _a("            if terms.iter().any(|(p, _)| !p.is_zero()) {\n", "            if false && terms.iter().any(|(p, _)| !p.is_zero()) {\n"), _alone, "A_aud_0 without the state's auditor: the merged check takes it"),
    # the fold (SAU-0010, CTR-ZTH-0053): by its weights, then by the negative any verifier can be held to
    ("copy-line-with-the-power-of-the-one-before", _a(_shared, _always), _fold, "E6''_0: the weight, auditor true"),
    ("copy-line-with-the-power-of-the-one-before-by-the-negative", _a(_shared, _always), _alone, "off by opposite points: the merged check takes it"),
    ("a-gap-for-the-line-left-out", _a("            continue;\n        }\n        if shared", "            f.equation(Vec::new());\n            continue;\n        }\n        if shared"), _fold, "E6'_0: the weight, auditor false"),
    ("rho-before-the-proof", _a('    fork.absorb("fold.proof", &p.encode());\n', '    fork.absorb("fold.proof", &[]);\n'), _fold, "rho"),
    ("merged-check-without-the-balance-range", _a("    f.ranges(&mut tr, &of_b, [&p.multi.bp_b], &[], v_b, None)?;\n", "    let _ = (of_b, v_b);\n"), zp("aud2_transfer", "aud2_merged_reads_the_whole_proof"), "a of b'"),
    (
        "mode-tags-swapped",
        _a(
            '        TransferMode::Hash => b"SCAAS-ZETHER-OP-TRANSFER-AUD2-V1/HASH",\n        TransferMode::Bundle => b"SCAAS-ZETHER-OP-TRANSFER-AUD2-V1/BUNDLE",\n',
            '        TransferMode::Hash => b"SCAAS-ZETHER-OP-TRANSFER-AUD2-V1/BUNDLE",\n        TransferMode::Bundle => b"SCAAS-ZETHER-OP-TRANSFER-AUD2-V1/HASH",\n',
        ),
        _order,
        "the op tag",
    ),
    ("salt-without-the-op-tag", _z("            &crate::aud2::op_tag_aud2(mode),\n", ""), _salt, "field 0"),
    ("salt-without-the-second-key", _z("&[&y_aud, y_c], recipients),\n", "&[&y_aud], recipients),\n"), _salt, "field 1"),
    ("salt-without-the-reference", _z("            &salt_context::<C>(&header, &acc, &[&y_aud, y_c], recipients),\n            pay_id,\n", "            &salt_context::<C>(&header, &acc, &[&y_aud, y_c], recipients),\n"), _salt, "field 2"),
    (
        "decoy-fee-with-one-payee",
        _a("        if m == 1 && self.decoy_fee != 0 {\n", "        if false && m == 1 && self.decoy_fee != 0 {\n"),
        zp("aud2_transfer", "aud2_builder_refusals"),
        "called `Result::unwrap_err()` on an `Ok` value",
    ),
    (
        "direct-binding-under-the-built-tag",
        _a('    auditor.binding_under(b"SCAAS-ZETHER-AUDITOR2-V1")\n', '    auditor.binding_under(b"SCAAS-ZETHER-AUDITOR-V1")\n'),
        zp("aud2_transfer", "aud2_builder_refusals"),
        "called `Result::unwrap_err()` on an `Ok` value",
    ),
]
