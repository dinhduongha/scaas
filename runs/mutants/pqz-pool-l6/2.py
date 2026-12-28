# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 2 (the class of every pool command). The test compares a class with the command that has it, so a row is killed once its
# command is listed: `class-pool-call-moved` from Task 5 (the dedications' confirm), its import twin from Task 9, `class-by-name`
# from the first task that lists one; `class-pool-call-unlisted` needs none. `Op::revise` is the Zether round's row.
_T = f"{CLI}/tests/cli.rs"
_M = cli_test("every_command_declares_its_confirm_class")


def _moved(call):
    return [
        (_T, f'    ("{call}", "sign"),\n', ""),
        (_T, "const PQZ_POOL_READS: &[&str] = &[", f'const PQZ_POOL_READS: &[&str] = &[\n    "{call}",'),
    ]


TASKS["2"] = [
    (
        "class-pool-call-moved",
        _moved("Confidential::pqz_anon_dedications_confirm"),
        _M,
        '(its SDK call "Confidential::pqz_anon_dedications_confirm")',
    ),
    (
        "class-pool-import-moved",
        _moved("Confidential::pqz_anon_view_key_import"),
        _M,
        '(its SDK call "Confidential::pqz_anon_view_key_import")',
    ),
    (
        "class-pool-call-unlisted",
        [(_T, '    ("Confidential::pqz_anon_ragequit_prove", "sign"),\n', "")],
        _M,
        "Confidential::pqz_anon_ragequit_prove: a pool call is on one side",
    ),
    (
        "class-by-name",
        [(_T, "        if *call == sdk {\n            return Some(class);", "        if false {\n            return Some(class);")],
        _M,
        '(its SDK call "Confidential::pqz_anon_',
    ),
]
