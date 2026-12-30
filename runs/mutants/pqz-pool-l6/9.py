# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 9 (the view key's file) on the PQZ pool's calls. The file's write and read are both pools'.
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"
_CONFIG = f"{CLI}/src/config.rs"


def _vk(test):
    return cli_test(f"pqz_view_key_tests::{test}")


_EXPORT = _vk("a_pqz_export_writes_its_key_to_a_new_file_alone")
_NOTICE = _vk("a_pqz_import_is_told_who_watches_before_anything_is_read")
_SOURCES = _vk("a_pqz_import_reads_a_file_or_a_descriptor_alone")
_STDIN = _vk("a_large_pqz_key_never_answers_its_own_notice")
_ASK = '        cx.ask(json!({"export": pqz_view_export(&scope, &terms), "file": out_file}), "no key was exported")?;\n'
_ROW = "{scope: PqzAnonViewScope, file: Option<String>}"
_SOURCE = '        let source = cx.key_source("view-key", file)?;\n        let c = sdk(cx)?.confidential();\n'
_ASKED = "        let notice = c.pqz_anon_view_key_import_notice(scope.clone())?;\n"
_TOLD = _ASKED + "        // `told` is this answer\n"
_TOLD += '        let told = cx.ask(json!({"import": scope, "notice": notice}), "nothing was read").map(|()| true)?;\n'
_READ = "        let key = source.read(scaas_ua::facade::pqz_pool::POOL_VIEW_KEY_MAX)?;\n"
_KEY = "        let key = c.pqz_anon_view_key_export(scope.clone(), from, terms.check.clone()).await?;\n"
_ZERO = """                    self.stdin_record = true;
                    if !self.g.yes {
                        terminal()?;
                    }
"""
TASKS["9"] = [
    (
        "viewkey-in-json",
        [
            (
                _CALLS,
                '"scope": scope, "check": terms.check}))',
                '"scope": scope, "check": terms.check,\n'
                '            "key": key.with(|b| format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>()))}))',
            )
        ],
        _EXPORT,
        '"key": String("0x',
    ),
    (
        "viewkey-file-0644",
        [(_CONFIG, "OpenOptionsExt::mode(&mut o, 0o600)", "OpenOptionsExt::mode(&mut o, 0o644)")],
        _EXPORT,
        "100644",
    ),
    (
        "viewkey-overwrites",
        [(_CONFIG, "o.write(true).create_new(true);", "o.write(true).create(true).truncate(true);")],
        _vk("a_pqz_export_replaces_nothing"),
        'right: "Argument"',
    ),
    (
        "viewkey-import-before-notice",
        [(_CALLS, _READ, ""), (_CALLS, _TOLD, _READ + _TOLD)],
        _NOTICE,
        'left: "FileUnreadable"',
    ),
    (
        "viewkey-answer-from-key-stdin",
        [(_MAIN, _ZERO, "")],
        _STDIN,
        'right: "NoTerminal"',
    ),
    (
        "viewkey-fd0-needs-yes",
        [(_MAIN, _ZERO, _ZERO.replace("terminal()?;", 'return Err(Fail::cli("NoTerminal", "give --yes"));'))],
        _STDIN,
        'left: ("NoTerminal"',
    ),
    (
        "viewkey-lookup-by-bytes-ua",
        [
            (
                _CALLS,
                _READ,
                _READ + "        let mut scope = scope;\n"
                '        scope.ua = key.with(|b| format!("0x{}", b.iter().skip(2).take(32).map(|x| format!("{x:02x}")).collect::<String>()));\n',
            )
        ],
        _vk("a_pqz_import_reads_under_the_named_ua_alone"),
        'left: (true, false, "Ok")',
    ),
    (
        "viewkey-import-flag",
        [
            (_CALLS, _ROW, "{scope: PqzAnonViewScope, file: Option<String>, view_key: Option<String>}"),
            (
                _CALLS,
                _SOURCE + _ASKED,
                "        let source = match &view_key {\n            Some(_) => None,\n"
                '            None => Some(cx.key_source("view-key", file)?),\n        };\n'
                "        let c = sdk(cx)?.confidential();\n" + _ASKED,
            ),
            (
                _CALLS,
                _READ,
                "        let key = match source {\n"
                "            Some(s) => s.read(scaas_ua::facade::pqz_pool::POOL_VIEW_KEY_MAX)?,\n"
                "            None => {\n"
                "                let mut b = zeroize::Zeroizing::new(vec![]);\n"
                "                crate::flex::hex_into(&view_key.unwrap_or_default(), &mut b)?;\n"
                "                Arc::new(SecretBytes::from_zeroizing(b).map_err(SdkError::Ua)?)\n"
                "            }\n        };\n",
            ),
        ],
        _SOURCES,
        'left: "Ok"',
    ),
    (
        "viewkey-export-before-confirm",
        [
            (
                _CALLS,
                _ASK,
                "        let early = c.pqz_anon_view_key_export(scope.clone(), from.clone(), terms.check.clone()).await?;\n"
                "        early.with(|b| crate::config::write_new(&out_file, b))?;\n" + _ASK,
            )
        ],
        _EXPORT,
        "written before the answer",
    ),
    (
        "viewkey-export-other-check",
        [(_CALLS, _KEY, _KEY.replace("terms.check.clone()", 'format!("0x{}", "11".repeat(32))'))],
        _EXPORT,
        'left: "Argument"',
    ),
    (
        "viewkey-told-without-answer",
        [(_CALLS, _TOLD, _TOLD.replace(".map(|()| true)?;", ".is_ok() || true;"))],
        _NOTICE,
        'left: "Ok"',
    ),
    (
        "viewkey-notice-not-the-sdks",
        [
            (
                _CALLS,
                "        let notice = c.pqz_anon_view_key_import_notice(scope.clone())?;\n",
                '        let notice = format!("this device watches {}", scope.ua);\n',
            )
        ],
        _NOTICE,
        "the SDK's words",
    ),
    (
        "viewkey-lines-not-printed",
        [(_CALLS, '"terms": terms, "lines": e.lines, "means"', '"terms": terms, "means"')],
        _EXPORT,
        "the SDK's lines: null",
    ),
]
