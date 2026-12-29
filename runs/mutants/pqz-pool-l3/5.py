# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 5 (PQP-0115's wire forms: the payment request, its bundle, the resend): each mutant killed by its named test of
# tests/pqz_pool_wire.rs, run alone, with that test's own failure text (the k test needs feature vectors: its derivation
# counter and the payee's a_k at k = 2^32 - 1).
_WIRE = f"{UA}/src/facade/pqz_pool/wire.rs"
_LEN = 'if s.len() != 2 + 2 * len || !s.starts_with("0x") {'


def _t5(path, features="--features vectors "):
    return ua_test(f"{features}--test pqz_pool_wire -- --exact {path}")


TASKS["5"] = [
    (
        "wire-kempk-length-any",
        [(_WIRE, _LEN, 'if (*name != "kemPk" && s.len() != 2 + 2 * len) || !s.starts_with("0x") {')],
        _t5("wire_refusals"),
        "kemPk/short: nothing returned, the one code",
    ),
    (
        "wire-sealednote-length-any",
        [(_WIRE, _LEN, 'if (*name != "sealedNote" && s.len() != 2 + 2 * len) || !s.starts_with("0x") {')],
        _t5("wire_refusals"),
        "sealedNote/short: nothing returned, the one code",
    ),
    (
        "wire-bundle-on-note-only",
        [
            (
                _WIRE,
                "Some(_) if origin == PqzPoolRequestOrigin::Published =>",
                "Some(_) if false && origin == PqzPoolRequestOrigin::Published =>",
            )
        ],
        _t5("wire_refusals"),
        "bundle/on-note-only: nothing returned, the one code",
    ),
    (
        "wire-ak-allows-q",
        [(_WIRE, "a_k.iter().any(|w| *w >= q)", "a_k.iter().any(|w| *w > q)")],
        _t5("ak_word_at_q_refused_below_q_accepted"),
        "aK/word-q",
    ),
    (
        "wire-k-zero-allowed",
        [(_WIRE, "|| k == 0 ||", "|| false ||")],
        _t5("k_zero_refused_max_taken"),
        "k/0",
    ),
]
