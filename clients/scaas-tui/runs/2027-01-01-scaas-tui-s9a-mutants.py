# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Plan S9a (scaas-tui; tests/user_profile.rs, local): a user profile's create, export and import. `check` | `run [name...]`: clients/scaas-sdk/runs/mutants_lib.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L

L.OUT = Path(__file__).parent
L.PREFIX = "2027-01-01-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]

S = "clients/scaas-tui/src/"
T = (
    "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 "
    "--features test-hooks --test user_profile "
)
SEEDS = T.replace("--test user_profile", "--test seeds")
REVIEW = T.replace("--test user_profile", "--test review")
VAULT = T.replace("--features test-hooks --test user_profile", "--features pqvault,test-hooks --test vault")

MUTANTS = [
    (
        "a setting kept without its confirm",
        [
            (
                S + "app/user_profile.rs",
                '            let yes = yes.filter(|(_, x)| x.text_value() == "yes");\n',
                '            let yes = yes.filter(|(_, x)| x.text_value() != "no");\n',
            )
        ],
        T + "an_import_keeps_what_is_confirmed",
        "a setting kept without its confirm",
    ),
    (
        "the hidden name drawn",
        [
            (
                S + "vm/seeds.rs",
                '    pub fn profile_create_hidden() -> Form {\n        let f = vec![\n            Field::secret("profile name"),\n',
                '    pub fn profile_create_hidden() -> Form {\n        let f = vec![\n            Field::text("profile name", 256),\n',
            )
        ],
        T + "a_create_and_an_export_are_reviewed",
        "a hidden name or a passphrase drawn",
    ),
    # S9A-1, a row per path back to a form (none for a chat form: its secret is moved out when it is sent)
    (
        "secrets kept in a busy lane's form",
        [(S + "app.rs", "                    f.again(Some(BUSY_LANE));\n", "                    f.busy = false;\n                    f.note = Some(BUSY_LANE);\n")],
        SEEDS + "a_busy_lanes_form_holds_no_secret",
    ),
    (
        "secrets kept after Esc from a review",
        [(S + "app.rs", "            f.again(note);\n", "            f.busy = false;\n            f.note = note;\n")],
        T + "a_form_that_comes_back_holds_no_secret",
        "refused: a secret field still holds",
    ),
    (
        "secrets kept after a refusal on the form",
        [(S + "app.rs", "            f.again(f.note);\n        }\n        out\n", "        }\n        out\n")],
        SEEDS + "a_form_that_comes_back_holds_no_secret",
        "Generate false: field 1",
    ),
    (
        "secrets kept after the answer's refusal",
        [
            (
                S + "app.rs",
                "        if let Some(Dialog::Form(f)) = &mut self.dialog {\n            f.again(Some(code));\n",
                "        if let Some(Dialog::Form(f)) = &mut self.dialog {\n            f.busy = false;\n            f.note = Some(code);\n",
            )
        ],
        SEEDS + "a_form_that_comes_back_holds_no_secret",
        "ProfileHidden false",
    ),
    (
        "an import's words wiped",
        [(S + "vm/seeds.rs", "x.secret && !(words && x.number.is_some())", "x.secret && !(words && x.number.is_none())")],
        SEEDS + "a_form_that_comes_back_holds_no_secret",
        "Import false: field 1",
    ),
    (
        "a full secret field drawn empty",
        [(S + "input/secret.rs", '(None, false) => "(filled)"', '(None, false) => "(empty)"')],
        SEEDS + "secret_field_shows_nothing",
    ),
    (
        "a stored secret copied into its field",
        [(S + "vm/vault.rs", "b.with(|v| x.stand(v))", "b.with(|v| x.fill(v))")],
        VAULT + "an_edit_replaces_keeps_or_erases_a_secret",
    ),
    (
        "an untouched secret among the changes",
        [(S + "app/vault.rs", "!x.unchanged()", "x.kept.is_none()")],
        VAULT + "a_title_edit_keeps_the_password",
        "no secret password",
    ),
    (
        "an erase not taken back",
        [(S + "app.rs", ".is_some_and(|x| x.unerase())", ".is_some_and(|_| false)")],
        VAULT + "an_edit_replaces_keeps_or_erases_a_secret",
    ),
    (
        "an erase not named in the review",
        [(S + "vault.rs", "            f if erased(k, f) =>", "            f if erased(k, f) && false =>")],
        VAULT + "an_edit_replaces_keeps_or_erases_a_secret",
    ),
    (
        "a seed's lock leaves an import's words",
        [(S + "app.rs", "Some(Dialog::Form(f)) if f.kind == Kind::Import =>", "Some(Dialog::Form(f)) if f.kind == Kind::Gate =>")],
        SEEDS + "a_lock_wipes_every_open_form",
        "the words of an import",
    ),
    # S9A-2 to S9A-7
    (
        "plain http not said",
        [(S + "vm/user_profile.rs", "if http { PLAIN_HTTP }", "if false && http { PLAIN_HTTP }")],
        T + "an_import_keeps_what_is_confirmed",
        "over plain http",
    ),
    (
        "a late success closes another dialog",
        [(S + "app/user_profile.rs", "            (Ok(()), false) => vec![],\n", "            (Ok(()), false) => self.close(),\n")],
        T + "a_late_answer_touches_no_other_dialog",
        "closed by another's answer",
    ),
    (
        "a late refusal lost",
        [(S + "app/user_profile.rs", "                    self.user_profile.note = Some(code);\n                } else", "                } else")],
        T + "a_late_answer_touches_no_other_dialog",
    ),
    (
        "a second call while one runs",
        [(S + "app/user_profile.rs", "        self.user_profile.busy = c.is_some();\n", "")],
        T + "a_late_answer_touches_no_other_dialog",
        "waiting for the SDK",
    ),
    (
        "a passphrase set late closes another dialog",
        [(S + "app/user_profile.rs", "            Some(Dialog::Form(f)) if f.kind == Kind::ProfileProtect => Some(f.then),\n", "            Some(Dialog::Form(f)) => Some(f.then),\n")],
        T + "a_late_answer_touches_no_other_dialog",
    ),
    (
        "the path reviewed as typed",
        [(S + "app/user_profile.rs", "std::path::absolute(x.text_value())", "Ok::<_, std::io::Error>(std::path::PathBuf::from(x.text_value()))")],
        T + "a_create_and_an_export_are_reviewed",
    ),
    (
        "a line break in a path",
        [(S + "app/user_profile.rs", "    x.text_value().chars().any(char::is_control)\n", "    x.text_value().is_empty()\n")],
        T + "a_path_holds_no_line_break",
    ),
    (
        "an existing file refused without its words",
        [(S + "user_profile.rs", '"Argument" if there => FILE_EXISTS', '"Argument" if !there => FILE_EXISTS')],
        T + "an_import_keeps_what_is_confirmed",
    ),
    (
        "the payer's note names no way on",
        [(S + "ui/review.rs", 'Err(format!("{n}. {LEAVE}"))', 'Err(format!("{n}. "))')],
        REVIEW + "refused_gateway_keeps_the_payer",
    ),
]

if __name__ == "__main__":
    L.main("s9a", MUTANTS)
