# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 2 (the class of every pool command). The test compares a class with the command that has it, so a row is killed once its
# command is listed: `class-by-name` and `class-pool-call-moved` from Task 3 (the dedications' confirm), its import twin from Task 9,
# `revise-class-not-op` from Task 7; `class-pool-call-unlisted` needs none.
_T = f"{CLI}/tests/cli.rs"
_M = cli_test("every_command_declares_its_confirm_class")


def _moved(call):
    return [
        (_T, f'    ("{call}", "sign"),\n', ""),
        (_T, "const POOL_CONFIRMS: [(&str, &str); 32] = [", "const POOL_CONFIRMS: [(&str, &str); 31] = ["),
        (_T, "const POOL_READS: [&str; 31] = [", f'const POOL_READS: [&str; 32] = [\n    "{call}",'),
    ]


TASKS["2"] = [
    (
        "class-pool-call-moved",
        _moved("Confidential::zether_anon_dedications_confirm"),
        _M,
        "(its SDK call \"Confidential::zether_anon_dedications_confirm\")",
    ),
    (
        "class-pool-import-moved",
        _moved("Confidential::zether_anon_view_key_import"),
        _M,
        "(its SDK call \"Confidential::zether_anon_view_key_import\")",
    ),
    (
        "class-pool-call-unlisted",
        [
            (_T, '    ("Confidential::zether_anon_ragequit_prove", "sign"),\n', ""),
            (_T, "const POOL_CONFIRMS: [(&str, &str); 32] = [", "const POOL_CONFIRMS: [(&str, &str); 31] = ["),
        ],
        _M,
        "Confidential::zether_anon_ragequit_prove: a pool call is on one side",
    ),
    (
        "class-by-name",
        [(_T, "POOL_CONFIRMS.iter().find(|(c, _)| *c == sdk)", "POOL_CONFIRMS.iter().find(|_| false)")],
        _M,
        # the first listed command whose call's name does not say its class
        "(its SDK call \"Op::resend_linked\")",
    ),
    (
        "revise-class-not-op",
        [(_T, '("Op::revise", "op")', '("Op::revise", "sign")')],
        _M,
        '(its SDK call "Op::revise")',
    ),
]
