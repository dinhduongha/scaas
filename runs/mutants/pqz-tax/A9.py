# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A9: the taxed openings and the per-payment seal guard in pqz-ffi. One mutant per field of the fingerprint, each of
them killed by that field's own case of guard_refuses_reused_seed; the form's three bytes add nothing the parts' number and
lengths do not say, so its mutant dies on guard_fingerprint_bytes."""

TAX = f"{PC}/ffi/src/tax.rs"
_G = "tax_guard"
_PQZL = f"{PC}/ffi/src/pqzl.rs"


def _field(name, old, new, case):
    return (f"field-{name}", [(TAX, old, new)], ffi(_G, "guard_refuses_reused_seed"), case)


_PARTY = "        party(&mut h, w);\n"
_AUD = "        party(&mut h, a);\n"
_HEAD = '    h.put(b"SCAAS-PQZ-SEAL-GUARD-TAX-V1")\n        .put(p.chain_uid)\n        .put(p.token);\n'
_PU = "    for g in &c.groups[..n] {\n"


def _no_u(g):
    return f"    for g in c.groups[..n].iter().enumerate().filter(|x| x.0 != {g}).map(|x| x.1) {{\n"


def _parties(what):
    """The field left out for one party: `who` is its leg, 3 the auditor."""
    out = []
    for k, who in enumerate(["payee", "tax-account", "fee-payee", "auditor"]):
        label = ["the payee", "the tax account", "the fee payee", "the auditor"][k]
        zero = {
            "UA": "z.ua = &[0; 32];",
            "key": "z.pk = &[0; PK_BYTES];",
            "key version": "z.key_version = 0;",
            "opening KEM key": "z.kem_pk = &[];",
        }[what]
        if k < 3:
            new = f"        let mut z = *w;\n        if j == {k} {{\n            {zero}\n        }}\n        party(&mut h, &z);\n"
            edit = (TAX, _PARTY, new)
        else:
            edit = (TAX, _AUD, f"        let mut z = *a;\n        {zero}\n        party(&mut h, &z);\n")
        slug = what.replace(" ", "-").lower()
        out.append((f"field-{who}-{slug}", [edit], ffi(_G, "guard_refuses_reused_seed"), f"{label}'s {what}"))
    return out


_FP = "        let key = self.admit(seed_enc, &fp)?;\n        if !gives_u"
TASKS["A9"] = [
    _field("chain", _HEAD, _HEAD.replace("\n        .put(p.chain_uid)", ""), "the chain"),
    _field("token", _HEAD, _HEAD.replace("\n        .put(p.token)", ""), "the token"),
    _field("pay-id", "    h.put(p.pay_id);\n", "", "payId"),
    _field("u-f", "                h.packed(&c.groups[n].u[..]);\n", "", "P(u_f)"),
    _field("u-pay", _PU, _no_u(0), "P(u_pay)"),
    _field("u-fee", _PU, _no_u(1), "P(u_fee)"),
    _field("v-f", "            h.packed(&c.v_f);\n", "", "P(v_f)"),
    *[
        _field(
            f"v-{j}",
            "        h.packed(&c.v[j]);\n",
            f"        if j != {j} {{ h.packed(&c.v[j]); }}\n",
            f"P(v_{j})",
        )
        for j in range(3)
    ],
    *[_field(f"v-a{j}", "        if aud {\n", f"        if aud && j != {j} {{\n", f"P(v_a{j})") for j in range(3)],
    *_parties("UA"),
    *_parties("key"),
    *_parties("key version"),
    *_parties("opening KEM key"),
    (
        "field-form",
        [(TAX, "            h.put(&[p.split as u8, fee as u8, aud as u8]);\n", "")],
        ffi(_G, "guard_fingerprint_bytes"),
        "tax_guard.rs",
    ),
    (
        "guard-per-credit",
        [
            (
                TAX,
                "            let o = seal_opening(\n",
                "            let one = keccak(&[&[role as u8, leg]]);\n"
                "            ok &= guard.admit(seed_enc, &one).map(|k| guard.record(k, one)).is_ok();\n"
                "            let o = seal_opening(\n",
            ),
            (TAX, "fn openings(p: &Payment,", "fn openings(guard: &mut Sealer, p: &Payment,"),
            (TAX, "openings(p, &enc, seed_enc)", "openings(self, p, &enc, seed_enc)"),
        ],
        ffi(_G, "guard_seals_whole_payment"),
        "Refused",
    ),
    (
        "fingerprint-not-compared",
        [(f"{PC}/ffi/src/opening.rs", "Some(f) if f != fp =>", "Some(f) if false && f != fp =>")],
        ffi(_G, "guard_refuses_reused_seed"),
        "the chain",
    ),
    (
        "guard-only-where-something-is-sealed",
        [
            (
                TAX,
                _FP,
                "        let key = if p.split { self.admit(seed_enc, &fp)? } else { [0; 32] };\n        if !gives_u",
            )
        ],
        ffi(_G, "guard_runs_with_zero_seals"),
        "N + 1",
    ),
    (
        "u-not-checked",
        [(TAX, "        if !gives_u(p, &enc, seed_enc)? {", "        if false && !gives_u(p, &enc, seed_enc)? {")],
        ffi(_G, "guard_fingerprint_is_the_sealers"),
        "u of group 0",
    ),
    (
        "recorded-before-the-seals",
        [
            (
                TAX,
                _FP,
                "        let key = self.admit(seed_enc, &fp)?;\n        self.record(key, fp);\n        if !gives_u",
            )
        ],
        ffi(_G, "guard_fingerprint_is_the_sealers"),
        "u of group 1",
    ),
    (
        "kek-without-the-leg",
        [
            (
                TAX,
                '"SCAAS-PQZ-OPEN-TAX-KEK-V1"[..], &[role as u8, leg]]',
                '"SCAAS-PQZ-OPEN-TAX-KEK-V1"[..], &[role as u8]]',
            )
        ],
        ffi(_G, "equal_kem_keys_separate_coins_and_kek"),
        "the kek info",
    ),
    (
        "kek-without-the-role",
        [(TAX, '"SCAAS-PQZ-OPEN-TAX-KEK-V1"[..], &[role as u8, leg]]', '"SCAAS-PQZ-OPEN-TAX-KEK-V1"[..], &[leg]]')],
        ffi(_G, "equal_kem_keys_separate_coins_and_kek"),
        "the kek info",
    ),
    (
        "coins-without-the-leg",
        [(TAX, "    h.update(&[role as u8, leg]);\n", "    h.update(&[role as u8]);\n")],
        ffi(_G, "equal_kem_keys_separate_coins_and_kek"),
        "the coins",
    ),
    (
        "coins-without-the-role",
        [(TAX, "    h.update(&[role as u8, leg]);\n", "    h.update(&[leg]);\n")],
        ffi(_G, "equal_kem_keys_separate_coins_and_kek"),
        "the coins",
    ),
    (
        "auditor-groups-from-0",
        [(TAX, "one(Role::Auditor, g, a,", "one(Role::Auditor, g - 1, a,")],
        ffi(_G, "equal_kem_keys_separate_coins_and_kek"),
        "role, index",
    ),
    # the review of A9 to A11
    *[
        (
            f"aad-without-{slug}",
            [(TAX, old, new)],
            ffi(_G, "guard_seals_whole_payment"),
            "the bytes",
        )
        for slug, old, new in [
            (
                "the-key-version",
                "        &who.key_version.to_be_bytes(),\n        &h.done(),",
                "        &[0; 8],\n        &h.done(),",
            ),
            ("the-v", "    vs.iter().for_each(|v| _ = h.packed(v));\n", ""),
        ]
    ],
    (
        "coins-from-no-seed",
        [
            (
                TAX,
                "let mut cn = coins(seed, role, leg, who.kem_pk);",
                "let mut cn = coins(&[0; 32], role, leg, who.kem_pk);",
            )
        ],
        ffi(_G, "guard_seals_whole_payment"),
        "the bytes",
    ),
    (
        "fee-leg-to-ua-0",
        [
            (
                TAX,
                "p.legs.get(2).is_none_or(|(w, _)| *w.ua != [0; 32])",
                "p.legs.get(2).is_none_or(|(w, _)| *w.ua != [1; 32])",
            )
        ],
        ffi(_G, "a_fee_leg_without_a_ua_is_refused"),
        "(false, true, false)",
    ),
    (
        "table-of-4095",
        [(f"{PC}/ffi/src/opening.rs", "SEALER_CAP: usize = 4096", "SEALER_CAP: usize = 4095")],
        ffi(_G, "guard_full_refuses"),
        "PTX-0022",
    ),
    (
        "full-refuses-a-recorded-seed",
        [
            (
                f"{PC}/ffi/src/opening.rs",
                "None if self.seen.len() >= SEALER_CAP =>",
                "_ if self.seen.len() >= SEALER_CAP =>",
            )
        ],
        ffi(_G, "guard_full_refuses"),
        "a recorded payment, 0",
    ),
    *[
        (name, edits, ffi("tax_fault", "tax_faults_and_freed_secrets"), text)
        for name, edits, text in [
            (
                "masks-not-cleared",
                [
                    (_PQZL, "        clear(self.vs.as_flattened_mut());\n", ""),
                    (_PQZL, "        clear(self.v.as_flattened_mut());\n", ""),
                ],
                "freed secrets after a fault at call",
            ),
            (
                "fault-in-the-guard-is-a-refusal",
                [(TAX, "if !gives_u(p, &enc, seed_enc)? {", "if !gives_u(p, &enc, seed_enc).unwrap_or(false) {")],
                "a fault at call 4",
            ),
            (
                "shape-not-checked",
                [(TAX, "        if !shape_ok(p) {", "        if false && !shape_ok(p) {")],
                "a fee leg to UA 0",
            ),
            ("opening-key-length-not-checked", [(TAX, "&& (!p.split\n", "&& (true\n")], "a short opening KEM key"),
            (
                "envelope-count-not-checked",
                [(TAX, "p.envelopes.len() <= 2", "p.envelopes.len() <= 3")],
                "three envelopes",
            ),
        ]
    ],
]
