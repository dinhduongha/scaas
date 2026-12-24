# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task PA3: R_NOTE_OUT_TAX (pqzh-ligero, pool/tax.rs). One per constant, range and row of PPX-0015; a value that is a constant of
the circuit is freed over the hook witness that uses the freed wire."""

TX = f"{PC}/pqzh/ligero/src/pool/tax.rs"
GD = f"{PC}/pqzh/ligero/src/pool/gadgets.rs"


def ph(name, file="pool_tax"):
    return (
        f"CARGO_INCREMENTAL=0 scripts/capped cargo test --manifest-path {PC}/pqzh/ligero/Cargo.toml --release --offline -j2"
        f" --features set-{SET},test-hooks --test {file} {name}"
    )


_LIE = ph("a_lying_sender_is_refused")
_E1 = "        let rv = enc_short(b, &polys_of(u), &sh.r, &sh.e1);"
_E2 = "            enc_leg(b, &polys_of(&l.pk), &polys_of(&l.v)[0], &rv, &o.e2, &dj);"
_E3 = "                enc_leg(b, &pk, &polys_of(va)[0], &rv, e2a, &dj);"
_SKIP = """        let rv = if g == {g} {{
            let r = b.long(&sh.r, crate::set::BETA_S);
            b.long(&sh.e1, crate::set::BETA_E);
            r
        }} else {{
            enc_short(b, &polys_of(u), &sh.r, &sh.e1)
        }};"""
_END = "            k = b.int(kv, bits, off);\n        }"
_HIGH = (
    "                true => x[i].lin(Fq(TAX_PPM), &n[i], -Fq(rate)).addc(c),\n                false => V::konst(c),"
)
_LOW = "    lower(b, &d[1], &d[0], t.tax_rate_lo, t.tax_floor);\n"
_UP = "    upper(b, &d[1], &d[0], t.tax_rate_hi, t.tax_cap);\n"

TASKS["PA3"] = [
    *[(f"no-E1-of-group-{g}", [(TX, _E1, _SKIP.format(g=g))], _LIE, f"u {g}: the honest prover") for g in (0, 1)],
    *[
        (
            f"no-E2-of-leg-{j}",
            [(TX, _E2, f"            if j != {j} {{\n{_E2}\n            }}")],
            _LIE,
            f"leg {j}: the honest prover",
        )
        for j in (0, 1, 2)
    ],
    *[
        (
            f"no-E3-of-copy-{j}",
            [(TX, _E3, f"                if j != {j} {{\n{_E3}\n                }}")],
            _LIE,
            f"copy {j}: the honest prover",
        )
        for j in (0, 1, 2)
    ],
    (
        "every-copy-at-window-0",
        [(TX, "xinv(p, 16 * win)", "xinv(p, 0 * win)")],
        ph("auditor_windows"),
        "the honest prover",
    ),
    (
        "the-window-by-the-leg",
        [(TX, "xinv(p, 16 * win)", "xinv(p, 16 * (win + j - win))")],
        ph("positives"),
        "NoteOutTaxFee2",
    ),
    ("no-row-S", [(TX, "    conserve(b, &limbs, &wl);\n", "")], _LIE, "sum: the verifier"),
    ("no-row-C", [(TX, "    eq_pub8(b, &c, &d8(&s.cw));\n", "")], _LIE, "cw: the honest prover"),
    ("no-row-L", [(TX, _LOW, "")], ph("a_bound_broken_is_refused"), "L: the verifier"),
    ("no-row-U", [(TX, _UP, "")], ph("a_bound_broken_is_refused"), "U: the verifier"),
    ("no-row-M", [(TX, "    nonneg(b, &net, UNIT_CARRY);\n", "")], ph("a_bound_broken_is_refused"), "M: the verifier"),
    (
        "no-row-F",
        [(TX, "    if let Some(f) = d.get(2) {", "    if let Some(f) = d.get(3) {")],
        ph("a_fee_below"),
        "c: the verifier",
    ),
    (
        "row-L-at-the-upper-rate",
        [(TX, _LOW, _LOW.replace("tax_rate_lo", "tax_rate_hi"))],
        ph("positives"),
        "T2 8-10 %",
    ),
    (
        "a-million-and-one",
        [(TX, "x[i].lin(Fq(TAX_PPM), &n[i]", "x[i].lin(Fq(TAX_PPM + 1), &n[i]")],
        ph("the_floor_is_exact"),
        "the top: the verifier",
    ),
    (
        "kappa-one-more",
        [(TX, "dg(TAX_PPM - 1, i)", "dg(TAX_PPM, i)")],
        ph("the_floor_is_exact"),
        "1,000 / 99: the verifier",
    ),
    ("kappa-dropped", [(TX, "dg(TAX_PPM - 1, i)", "dg(0, i)")], ph("a_bound_broken_is_refused"), "the control"),
    (
        "carries-of-21-bits",
        [(TX, "const RATE_CARRY: (usize, i64) = (22,", "const RATE_CARRY: (usize, i64) = (21,")],
        ph("carries_at_their_ends"),
        "witness",
    ),
    ("carries-around-2-pow-20", [(TX, "(22, 1 << 21)", "(22, 1 << 20)")], ph("carries_at_their_ends"), "witness"),
    (
        "slack-digits-of-3-bits",
        [(TX, "b.int(sv, 4, 0)", "b.int(sv, 3, 0)")],
        ph("a_bound_broken_is_refused"),
        "the control",
    ),
    ("no-borrow-in-row-M", [(TX, "= (1, 1);", "= (1, 0);")], ph("a_bound_broken_is_refused"), "the control"),
    (
        "S-carry-up-to-m",
        [(GD, "addc(Fq(m as u64 - 1))", "addc(Fq(m as u64))")],
        ph("cheat_carry_m", "pool_gadgets"),
        "k = m",
    ),
    (
        "bound-high-digit",
        [
            (
                TX,
                _HIGH,
                _HIGH.replace(
                    "V::konst(c),",
                    "{\n                    let one = i == 16 && cheat!(TaxHighDigit);\n"
                    "                    b.free(Fq(one as u64)).scale(Fq(TAX_PPM)).addc(c)\n                }",
                ),
            )
        ],
        ph("no_digit_above_15"),
        "TaxHighDigit",
    ),
    (
        "bound-end-carry",
        [
            (
                TX,
                _END,
                _END
                + " else {\n            let v = if cheat!(TaxEndCarry) { kv } else { X::from(Fq::ZERO) };\n            k = b.free(v);\n        }",
            )
        ],
        ph("no_digit_above_15"),
        "TaxEndCarry",
    ),
    ("the-prover-takes-any-width", [(TX, "wide | (v[3] >= W)", "false & wide")], ph("rule_table"), "2^64"),
    ("the-prover-takes-any-w", [(TX, "v[3] != w.w as u128", "false")], ph("rule_table"), "w changed"),
]
