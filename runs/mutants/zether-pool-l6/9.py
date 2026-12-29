# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 9 (the view key's file).
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"
_CONFIG = f"{CLI}/src/config.rs"


def _vk(test):
    return cli_test(f"view_key_tests::{test}")


_EXPORT = _vk("an_export_writes_its_key_to_a_new_file_alone")
_ASK = '        cx.ask(shown, "no key was exported")?;\n'
_ROW = "{scope: ZetherAnonViewScope, file: Option<String>}"
_SOURCE = '        let source = cx.key_source("view-key", file)?;\n'
_NOTICE = "        let c = sdk(cx)?.confidential();\n        let notice = c.zether_anon_view_key_import_notice(scope.clone())?;\n"
_READ = "        let key = source.read(scaas_ua::wallet::POOL_VIEW_KEY_MAX)?;\n"
_TOLD = _NOTICE + "        // `told` is this answer\n        let told = cx.ask("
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
                '"tier": scope.tier, "check": terms.check}))',
                '"tier": scope.tier, "check": terms.check,\n'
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
        _vk("an_export_replaces_nothing"),
        'right: "Argument"',
    ),
    (
        "viewkey-import-before-notice",
        [(_CALLS, _READ, ""), (_CALLS, _TOLD, _TOLD.replace("        let told", _READ + "        let told"))],
        _vk("the_watching_notice_is_answered_before_anything_is_read"),
        'left: "FileUnreadable"',
    ),
    (
        "viewkey-answer-from-key-stdin",
        [(_MAIN, _ZERO, "")],
        _vk("a_large_key_never_answers_its_own_notice"),
        'right: "NoTerminal"',
    ),
    (
        "viewkey-fd0-needs-yes",
        [(_MAIN, _ZERO, _ZERO.replace("terminal()?;", 'return Err(Fail::cli("NoTerminal", "give --yes"));'))],
        _vk("a_large_key_never_answers_its_own_notice"),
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
        _vk("an_import_reads_under_the_named_ua_alone"),
        'left: (true, false, "Ok")',
    ),
    (
        "viewkey-import-flag",
        [
            (_CALLS, _ROW, "{scope: ZetherAnonViewScope, file: Option<String>, view_key: Option<String>}"),
            (
                _CALLS,
                _SOURCE + _NOTICE,
                "        let source = match &view_key {\n            Some(_) => None,\n"
                '            None => Some(cx.key_source("view-key", file)?),\n        };\n' + _NOTICE,
            ),
            (
                _CALLS,
                _READ,
                "        let key = match source {\n"
                "            Some(s) => s.read(scaas_ua::wallet::POOL_VIEW_KEY_MAX)?,\n"
                "            None => {\n"
                "                let mut b = zeroize::Zeroizing::new(vec![]);\n"
                "                crate::flex::hex_into(&view_key.unwrap_or_default(), &mut b)?;\n"
                "                Arc::new(SecretBytes::from_zeroizing(b).map_err(SdkError::Ua)?)\n"
                "            }\n        };\n",
            ),
        ],
        _vk("an_import_reads_a_file_or_a_descriptor_alone"),
        'left: "Ok"',
    ),
    (
        "viewkey-export-before-confirm",
        [
            (
                _CALLS,
                _ASK,
                "        let early = c.zether_anon_view_key_export(scope.clone(), from.clone(), terms.check.clone()).await?;\n"
                "        early.with(|b| crate::config::write_new(&out_file, b))?;\n" + _ASK,
            )
        ],
        _EXPORT,
        "written before the answer",
    ),
    (
        "viewkey-export-other-check",
        [
            (
                _CALLS,
                "zether_anon_view_key_export(scope.clone(), from, terms.check.clone())",
                'zether_anon_view_key_export(scope.clone(), from, format!("0x{}", "11".repeat(32)))',
            )
        ],
        _EXPORT,
        'left: "PolicyRefused"',
    ),
    (
        "viewkey-told-without-answer",
        [(_CALLS, '"nothing was read").map(|()| true)?;\n' + _READ, '"nothing was read").is_ok() || true;\n' + _READ)],
        _vk("the_watching_notice_is_answered_before_anything_is_read"),
        'left: "Ok"',
    ),
    (
        "viewkey-taxed-envelopes-not-printed",
        [
            (
                _CALLS,
                "        if terms.taxed_envelopes {\n",
                '        if let Some(e) = shown["export"].as_object_mut() {\n            e.remove("taxed_envelopes");\n        }\n'
                "        if false {\n",
            )
        ],
        _EXPORT,
        '"taxed_envelopes": Bool(true)',
    ),
    (
        "view-request-not-own-seed-defaulted",
        [
            (_CALLS, "        let own = view.0.shown().own_seed;\n", "        let own = true;\n"),
            (_CALLS, "zether_anon_view_request(view.0, version, k, !own)", "zether_anon_view_request(view.0, version, k, own)"),
        ],
        _vk("every_view_confirm_shows_and_refuses"),
        "own seed spends from the address",
    ),
]
