# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 12 (what a preview asks and what it leaves). The quote is read again by `Op::quote` itself only at the submit, so the request
# added here is a read of the CLI's own before the prompt.
_MAIN = f"{CLI}/src/main.rs"
_PV = "pool_tax_tests::restart::preview::"
_AT = '"chain": p.chain(), "entry": p.entry()});\n        let of = self'

TASKS["12"] = [
    (
        "cli-reads-before-the-prompt",
        [
            (
                _MAIN,
                _AT,
                _AT.replace(
                    "        let of",
                    '        let id = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf".to_string();\n'
                    "        let _ = self.sdk()?.wallet().balances(id, p.chain()).await;\n        let of",
                ),
            )
        ],
        cli_test(f"{_PV}every_outcome_of_a_preview_asks_the_same"),
        "the outcome shows in the requests",
    ),
    (
        "cli-keeps-a-draft-at-the-prompt",
        [
            (
                _MAIN,
                _AT,
                _AT.replace(
                    "        let of",
                    "        let d = std::path::PathBuf::from(self.g.data_dir.clone().unwrap_or_default());\n"
                    '        let _ = std::fs::write(d.join("draft.json"), shown.to_string());\n        let of',
                ),
            )
        ],
        cli_test(f"{_PV}cancelled_pool_preview_leaves_nothing_cli"),
        "draft.json",
    ),
]
