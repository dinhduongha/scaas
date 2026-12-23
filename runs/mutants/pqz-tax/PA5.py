# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task PA5: the pool's taxed payout in pqz-ffi: its groups, their seeds, the windows and its guard."""

_PG, _PS = "pool_tax_groups", "pool_tax_guard"
_POOL_SEED = "        let mut seed = grp_seed(seed_pay, 1 + g as u32, legs);\n"
_POOL_DISTINCT = (
    "    if !distinct(&keys) {\n        return Ok(None);\n    }\n    let mut out = empty();\n    let groups"
)
_POOL_FORM = "&[p.split as u8, fee as u8, n as u8, aud as u8]"

TASKS["PA5"] = [
    (
        "fee-group-from-the-payment-groups-seed",
        [
            (
                ENC,
                _POOL_SEED,
                "        let s1 = grp_seed(seed_pay, 1, &all[..2]);\n"
                "        let mut seed = if g == 0 { grp_seed(seed_pay, 1, legs) } else { grp_seed(&s1, 2, legs) };\n",
            ),
            (ENC, "        let legs = &legs[js];\n", "        let (all, legs) = (legs, &legs[js]);\n"),
        ],
        ffi(_PG, "payment_seed_does_not_open_fee"),
        "control: the fee payee's own seed",
    ),
    (
        "both-groups-under-one-seed",
        [
            (
                ENC,
                _POOL_SEED,
                "        let _ = g;\n        let mut seed = grp_seed(seed_pay, 1, &all[..2]);\n",
            ),
            (ENC, "        let legs = &legs[js];\n", "        let (all, legs) = (legs, &legs[js]);\n"),
        ],
        ffi(_PG, "payment_seed_does_not_open_fee"),
        "control: the fee payee's own seed",
    ),
    (
        "two-copies-at-one-window",
        [(ENC, "win[a0 + i] = i as u8;", "win[a0 + i] = i.min(1) as u8;")],
        ffi(_PG, "auditor_windows"),
        "the shared group",
    ),
    (
        "fee-leg-shared-on-an-opening-token",
        [(ENC, "if !split && legs <= ", "if legs <= ")],
        ffi(_PG, "groups_per_key_class"),
        "(true, true, false)",
    ),
    (
        "fee-leg-never-shared",
        [(ENC, "if !split && legs <= ", "if legs < 3 && !split && legs <= ")],
        ffi(_PG, "groups_per_key_class"),
        "(false, true, false)",
    ),
    (
        "equal-keys-left-to-enc",
        [(ENC, _POOL_DISTINCT, _POOL_DISTINCT.replace("if !", "if false && !"))],
        ffi(_PG, "equal_keys_refused"),
        "(true, true, false): keys",
    ),
    (
        "guard-only-where-something-is-sealed",
        [
            (
                TAX,
                _FP,
                "        let sealed = p.split || !p.envelopes.is_empty();\n"
                "        let key = if sealed { self.admit(seed_enc, &fp)? } else { [0; 32] };\n        if !gives_u",
            )
        ],
        ffi(_PS, "guard_registryKey_noEnvelope_stillGuarded"),
        "N + 1",
    ),
    *[
        (
            f"fingerprint-without-{x}",
            [(TAX, f"            b.extend_from_slice({x});\n", f"            let _ = {x};\n")],
            ffi(_PS, "guard_refuses_reused_seed"),
            f"S = true, {x}",
        )
        for x in ("nf", "salt")
    ],
    (
        "form-without-the-number-of-groups",
        [(TAX, _POOL_FORM, _POOL_FORM.replace(" n as u8,", ""))],
        ffi(_PS, "guard_fingerprint_bytes"),
        "pool_tax_guard.rs",
    ),
]
