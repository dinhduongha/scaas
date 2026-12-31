# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A8: the taxed encryption's groups, windows and key comparison in pqz-ffi."""

ENC = f"{PC}/ffi/src/tax_enc.rs"


def ffi(target, name):
    return (
        f"CARGO_INCREMENTAL=0 scripts/capped cargo test --manifest-path {PC}/ffi/Cargo.toml --release --offline -j2"
        f" --no-default-features --features pqzl-rust,set-{SET},prove,test-hooks --test {target} {name}"
    )


_SEED = "            grp_seed(seed_enc, 1 + g as u32, legs)"
_DISTINCT = "    if !distinct(&keys) {\n        return Ok(None);\n    }\n    let mut out = empty();\n    let groups = balance_groups("
TASKS["A8"] = [
    (
        "fee-group-from-the-payment-seed",
        [
            (
                ENC,
                _SEED,
                "            let s1 = grp_seed(seed_enc, 1, &all[..2]);\n"
                "            if g == 0 { s1 } else { grp_seed(&s1, 2, legs) }",
            ),
            (
                ENC,
                "        let legs = &legs[js];\n        let mut seed = if split {",
                "        let (all, legs) = (legs, &legs[js]);\n        let mut seed = if split {",
            ),
        ],
        ffi("tax_groups", "payment_seed_does_not_open_fee"),
        "the payment group's seed opens the fee leg",
    ),
    (
        "equal-keys-left-to-enc",
        [(ENC, _DISTINCT, _DISTINCT.replace("if !", "if false && !"))],
        ffi("tax_groups", "tax_enc_equal_keys_refused"),
        "equal",
    ),
    (
        "both-copies-at-window-0",
        [(ENC, "win[a0 + i] = i as u8;", "win[a0 + i] = 0 * i as u8;")],
        ffi("tax_groups", "tax_auditor_windows"),
        "a form with the auditor",
    ),
    (
        "ua-out-of-the-group-seed",
        [(ENC, "        h.update(l.ua);\n", "")],
        ffi("tax_groups", "another_party_another_group_seed"),
        "tax_groups.rs",
    ),
    (
        "key-out-of-the-group-seed",
        [(ENC, "        h.update(&keccak(&[&l.pk[..]]));\n", "")],
        ffi("tax_groups", "another_party_another_group_seed"),
        "tax_groups.rs",
    ),
    (
        "own-group-from-a-leg-seed",
        [
            (
                ENC,
                "    if split && enc_group(&mut out, &[], own, None, None, seed_enc)?.is_none() {",
                "    let s1 = grp_seed(seed_enc, 1, &legs[..2]);\n"
                "    if split && enc_group(&mut out, &[], own, None, None, &s1)?.is_none() {",
            )
        ],
        ffi("tax_groups", "tax_enc_every_form"),
        "seed_enc",
    ),
    (
        "auditor-noise-dropped",
        [(ENC, "    out.e2_a.extend_from_slice(&c.e2[a0..c0]);\n", "")],
        ffi("tax_groups", "tax_enc_every_form"),
        "tax_groups.rs:240",
    ),
    (
        "fault-answered-as-a-refusal",
        [(ENC, "    let Some(c) = c? else {", "    let Some(c) = c.ok().flatten() else {")],
        ffi("tax_fault", "tax_faults_and_freed_secrets"),
        "no worker",
    ),
    (
        "digits-not-cleared",
        [(ENC, "    msgs.iter_mut().for_each(|m| pl::clear(m));\n", "")],
        ffi("tax_fault", "tax_faults_and_freed_secrets"),
        "a fault",
    ),
]
