# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 19 Step 0 (a record input from a file, no salt in a flag).
_S = cli_test("salt_never_in_a_flag")
_MAIN = f"{CLI}/src/main.rs"
_TYPED = cli_test("no_secret_flag_exists")
TASKS["19-0"] = [
    (
        "salt-inline-accepted",
        [(_MAIN, "Some(v) if salted(v) =>", "Some(v) if salted(v) && v.is_null() =>")],
        _S,
        ", inline",
    ),
    (
        "salt-refusal-echoes-the-value",
        [
            (
                _MAIN,
                'return Err(no(n, "holds a salt; give it by its -file form"))',
                'return Err(no(n, &format!("holds a salt: {v}")))',
            )
        ],
        _S,
        "the salt is shown",
    ),
    (
        "inline-value-of-another-type-quoted",
        [
            (_MAIN, "let record = !calls::records(&line.cmd).is_empty();", "let record = line.map.values().all(|v| v.as_object().is_none_or(|m| m.len() > 1));"),
        ],
        _S,
        "the salt is shown",
    ),
    (
        "word-without-a-flag-quoted",
        [(f"{CLI}/src/flex.rs", 'format!("word {} after the command is no --flag", i + 1)', 'format!("a --flag, not {}", short(w))')],
        _TYPED,
        "a secret is quoted",
    ),
    (
        "option-refused-with-its-value",
        [(_MAIN, "let named = opt.split_once('=').map_or(opt, |(n, _)| n);", "let named = opt;")],
        _TYPED,
        "a secret is quoted",
    ),
    (
        "unknown-command-quoted",
        [(_MAIN, 'return Err(Fail::cli("UnknownCommand", NO_COMMAND));', 'return Err(Fail::cli("UnknownCommand", cmd));')],
        _TYPED,
        "a secret is quoted",
    ),
    (
        "file-input-unbounded",
        [(f"{CLI}/src/config.rs", "    r.take(max + 1)\n", "    r.take(u64::MAX)\n"),
         (f"{CLI}/src/config.rs", "    if s.len() as u64 > max {\n        return Err(Fail::cli(\"FileTooLarge\", name));", "    if s.len() as u64 == u64::MAX {\n        return Err(Fail::cli(\"FileTooLarge\", name));")],
        _S,
        "too large",
    ),
    (
        "file-input-mode-unchecked",
        [(f"{CLI}/src/config.rs", "m.permissions().mode() & 0o077 != 0", "m.permissions().mode() & 0o007 != 0")],
        _S,
        "a file others can read",
    ),
    # the answer read from the stdin that gave the record: neither the early check nor `answer` sees that it did
    (
        "stdin-input-answers-the-confirm",
        [
            (_MAIN, "            cx.stdin_record = true;\n", ""),
            (_MAIN, "if calls::may_ask(&line.cmd, &line.map) && !cx.g.yes {", "if cx.stdin_record && !cx.g.yes {"),
        ],
        _S,
        "stdin, no terminal",
    ),
    (
        "process-list-note-dropped",
        [
            (
                f"{CLI}/src/calls.rs",
                '"confidential zether-tax-invoice",\n        &["amount", "tax_amount", "pay_no"]',
                '"confidential zether-tax-invoice",\n        &["amount", "pay_no"]',
            )
        ],
        cli_test("amount_flags_name_the_process_list"),
        "Confidential::zether_tax_invoice",
    ),
]
