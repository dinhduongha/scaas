# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T1's mutants (the SDK plan's runner form: clients/scaas-sdk/runs/mutants_lib.py): each must turn the named
test red. Modes `run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
T = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 "
TEXT = "clients/scaas-tui/src/ui/text.rs"
TERM = "clients/scaas-tui/src/term.rs"
CONFIG = "clients/scaas-tui/src/config.rs"
MUTANTS = [
    ("label passes U+202E", [(TEXT, "fn label_char(c: char) -> bool {\n",
                              "fn label_char(c: char) -> bool {\n    if c == '\\u{202E}' {\n        return true;\n    }\n")],
     T + "--test text inert_allow_list"),
    ("inert_value bounded", [(TEXT, "    build(text, Allow::Ascii, None)\n}\n\n/// A node `code`",
                              "    build(text, Allow::Ascii, Some(NAME_MAX))\n}\n\n/// A node `code`")],
     T + "--test text inert_value_never_strips"),
    ("no :// break", [(TEXT, 'if rest.starts_with("://") {', 'if false && rest.starts_with("://") {')],
     T + "--test text links_broken"),
    ("panic hook skips the clear", [(TERM, "let mut b = clear_bytes(w, h);", "let mut b: Vec<u8> = Vec::new();")],
     T + "--features test-hooks --test pty panic_aborts"),
    ("panic hook restores without aborting", [(TERM, "        std::process::abort();\n", "")],
     T + "--features test-hooks --test pty panic_aborts"),
    ("profile of another digest accepted", [("clients/scaas-tui/src/chain_profiles.rs", "if sha256_hex(text) != pinned {",
                                             "if sha256_hex(text) != pinned && false {")],
     T + "--test chain_profiles profiles_pinned"),
    ("cap above the build's accepted", [(CONFIG, "(Ok(b), Ok(x)) if x <= b => Ok(Some(a.clone())),",
                                         "(Ok(_), Ok(_)) => Ok(Some(a.clone())),")],
     T + "--test config caps_lower_only"),
    ("credential value accepted", [(CONFIG, "#[derive(Deserialize)]\n#[serde(deny_unknown_fields)]\nstruct Credential {",
                                    "#[derive(Deserialize)]\nstruct Credential {")],
     T + "--test config config_refuses"),
    ("feature-bit check skipped", [("clients/scaas-tui/src/lib.rs", "if mask & bit != 0 {", "if mask & bit != 0 && false {")],
     T + "--test term start_refuses_feature_bits"),
    ("an in-repo crate names a log subscriber", [("clients/pqchat-core/src/drops.rs", "pub enum DropReason {\n",
                                                  "// tracing_subscriber::fmt::init();\npub enum DropReason {\n")],
     T + "--test feature_tree no_log_subscriber"),
]

if __name__ == "__main__":
    L.main("t1", MUTANTS)
