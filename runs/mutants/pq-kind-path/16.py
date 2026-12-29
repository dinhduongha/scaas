# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 16 (KP-12, KP-13: the SDK reads each kind's path): the single answer for all kinds restored, at the read and at the
# quote; the Falcon kinds left unread; the path filter dropped for a Falcon kind; a line row's `precompile` read as the
# verifier's; `solidity` parsed outside a Falcon verifier's row.
_SDK = "clients/scaas-sdk"
_LINE = f"{_SDK}/src/line.rs"
_GAS = f"{_SDK}/src/op/gas.rs"
_CFG = f"{_SDK}/src/config.rs"


def _sdk(test):
    return f"cd {_SDK} && ../../scripts/capped cargo test --lib -- {test}"


def _failed(test):
    return f"test {test} ... FAILED"


_READ = "op::tests::pq_verify_path_is_read_per_kind"
_ML = "op::gas::tests::mldsa_path_per_kind"
_FN = "op::gas::tests::falcon_path_per_kind"
_PARSE = "op::gas::tests::solidity_path_parses_only_as_a_verifier_path"
TASKS["16"] = [
    (
        # the read's single answer: one kind off its precompile puts every kind off
        "read-one-answer-off",
        [(_LINE, '''.is_ok_and(named) {
            on.push(kind);
        }''', '''.is_ok_and(named) {
            on.push(kind);
        } else {
            return Vec::new();
        }''')],
        _sdk(_READ),
        _failed(_READ),
    ),
    (
        # the read's single answer: a failed read of one kind is every kind's software path
        "read-one-answer-failed",
        [(_LINE, '''        let Ok(v) = view(pool, r, verifierOfCall { kind }).await else {
            continue;
        };''', '''        let Ok(v) = view(pool, r, verifierOfCall { kind }).await else {
            return Vec::new();
        };''')],
        _sdk(_READ),
        _failed(_READ),
    ),
    (
        # the Falcon kinds not read (as built): never on a precompile
        "falcon-unread",
        [(_LINE, '''        .filter(|k| PQ_VERIFY.contains(k) || P256.contains(k))''', '''        .filter(|k| scaas_ua::mldsa_cache::parts(*k) > 0 || P256.contains(k))''')],
        _sdk(_READ),
        _failed(_READ),
    ),
    (
        # the quote's single answer: every ML-DSA kind on its precompile or none
        "quote-one-answer",
        [(_GAS, '''        let pre = precompiled.contains(&signer);
        let v = verify_row(''', '''        let pre = crate::line::PQ_VERIFY
            .iter()
            .filter(|k| scaas_ua::mldsa_cache::parts(**k) > 0)
            .all(|k| precompiled.contains(k));
        let v = verify_row(''')],
        _sdk(_ML),
        _failed(_ML),
    ),
    (
        # the path filter dropped for a Falcon kind (as built)
        "falcon-filter-dropped",
        [(_GAS, '''    let falcon = crate::line::FNDSA.contains(&signer);''', '''    let falcon = false;''')],
        _sdk(_FN),
        _failed(_FN),
    ),
    (
        # a line row's `precompile` (depth >= 1) read as the verifier's
        "line-row-as-verifier",
        [(_GAS, '''    let on_pre =
        |v: &GasVerify| v.line.depth == 0 && v.line.path.as_deref() == Some(PRECOMPILE_PATH);''', '''    let on_pre = |v: &GasVerify| v.line.path.as_deref() == Some(PRECOMPILE_PATH);''')],
        _sdk(_FN),
        _failed(_FN),
    ),
    (
        # `solidity` parsed on any row
        "solidity-anywhere",
        [(_CFG, '''                && !([FNDSA, P256].concat().contains(&row.signer)
                    && row.line.depth == 0
                    && !row.line.write)''', '''                && false''')],
        _sdk(_PARSE),
        _failed(_PARSE),
    ),
]
