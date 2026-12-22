# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 12b (controller call 13; the witness types through pqz-ffi): `prove()` with L0's real prover, killed by the two
# `real_prove_*` tests of tests/pqz_pool_payout.rs. No mutant for the types' Debug, their wipe or the word check: those lines
# are pqzh-ligero's (its own lists), and pqz-ffi's re-export has no behaviour to change.
_P12B = f"{UA}/src/facade/pqz_pool/prove.rs"
_CALL = "    proved(|_| pqz_ffi::pool::prove(op, stmt, wit))\n"


def _t12b(name):
    return ua_test(f"--features vectors --test pqz_pool_payout -- --exact v::{name}")


TASKS["12b"] = [
    (
        "real-prove-ignores-randomness-failure",
        [(_P12B, "    let rnd = draw::<32>()?;\n", "    let rnd = draw::<32>().unwrap_or_default();\n")],
        _t12b("real_prove_refused_when_randomness_fails_or_is_zero"),
        "Fails: a proof all the same",
    ),
    (
        "real-prove-skips-the-draw",
        [(_P12B, _CALL, "    pqz_ffi::pool::prove(op, stmt, wit).map_err(|_| Error::Argument)\n")],
        _t12b("real_prove_refused_when_randomness_fails_or_is_zero"),
        "Fails: a proof all the same",
    ),
    (
        "real-prover-error-dropped",
        [(_P12B, _CALL, "    proved(|_| Ok(pqz_ffi::pool::prove(op, stmt, wit).unwrap_or_default()))\n")],
        _t12b("real_prove_refuses_a_wrong_witness"),
        "another ask",
    ),
]
