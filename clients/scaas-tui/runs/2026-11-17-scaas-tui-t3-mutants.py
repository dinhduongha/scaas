# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T3's mutants (the SDK plan's runner form: clients/scaas-sdk/runs/mutants_lib.py): each must turn the named
test red. Modes `run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
T = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j1 "
S = T + "--test seeds "
P = T + "--features test-hooks --test pty "
UI = "clients/scaas-tui/src/ui/backup.rs"
SEC = "clients/scaas-tui/src/input/secret.rs"
APP = "clients/scaas-tui/src/app.rs"
LIB = "clients/scaas-tui/src/lib.rs"
DRAW_SECRET = (UI, "    } else if x.secret {\n", "    } else if false {\n")
MUTANTS = [
    ("echo the typed character",
     [DRAW_SECRET, (SEC, "        if self.secret {\n            \"\"\n        } else {\n",
                    "        if false {\n            \"\"\n        } else {\n")],
     S + "secret_field_shows_nothing"),
    ("draw a mask per character",
     [DRAW_SECRET, (SEC, "        if self.secret {\n            \"\"\n        } else {\n",
                    "        if self.secret {\n            \"****************************************\"\n"
                    "                .get(..self.buf.len().min(40))\n                .unwrap_or_default()\n"
                    "        } else {\n")],
     S + "secret_field_shows_nothing"),
    ("skip the overwrite after the reveal",
     [(APP, "    fn leave_reveal(&mut self, seed: String) -> Vec<Cmd> {\n        let mut out = self.close();\n",
       "    fn leave_reveal(&mut self, seed: String) -> Vec<Cmd> {\n        self.dialog = None;\n"
       "        let mut out = vec![];\n")],
     P + "reveal_shown_only_in_reveal"),
    ("reveal without the typed word",
     [(APP, "let ok = f.fields.first().is_some_and(|x| x.is(GATE_WORD));", "let ok = true;")],
     S + "reveal_needs_typed_word"),
    ("purge at exit when the alternate screen worked",
     [("clients/scaas-tui/src/term.rs", "b.extend_from_slice(b\"\\x1b[?2004l",
       "b.extend_from_slice(b\"\\x1b[3J\\x1b[?2004l")],
     P + "purge_only_when_unconfirmed"),
    ("let the idle deadline reset on an SDK event",
     [(APP, "        use scaas_sdk::Event as E;\n        match e {\n",
       "        use scaas_sdk::Event as E;\n        self.idle.touched = true;\n        match e {\n")],
     S + "idle_locks"),
    ("count ticks instead of the clock",
     [("clients/scaas-tui/src/idle.rs",
       "            self.deadline = Some(now + Duration::from_secs(self.secs));\n            return false;\n        }\n"
       "        match self.deadline {\n            Some(d) if now >= d => {\n                self.deadline = None;\n"
       "                true\n            }\n            _ => false,\n        }\n",
       "            self.deadline = Some(Duration::from_secs(self.secs));\n            return false;\n        }\n"
       "        let _ = now;\n        match self.deadline {\n            Some(d) if d <= Duration::from_secs(1) => {\n"
       "                self.deadline = None;\n                true\n            }\n"
       "            Some(d) => {\n                self.deadline = Some(d - Duration::from_secs(1));\n                false\n"
       "            }\n            _ => false,\n        }\n")],
     S + "idle_after_clock_jump"),
    ("skip the hang-up lock",
     # plan T5 (second half): the hang-up arm waits for the signed rows, then exits through the same lock
     [(LIB, "_ = hup.recv() => {\n                let mut c = app.quit();\n                c.extend(app.tick(idle::now()));\n                c\n            }",
       "_ = hup.recv() => {\n                term::restore();\n                return Ok(ExitCode::SUCCESS);\n            }")],
     P + "hangup_locks"),
    ("skip the suspend lock",
     [(LIB, "                app.suspend();\n                if let Some(r) = live.as_ref().and_then(|l| l.runner.as_ref()) {\n                    r.lock_all().await;\n",
       "                app.suspend();\n                if let Some(r) = live.as_ref().and_then(|l| l.runner.as_ref()) {\n")],
     P + "suspend_locks"),
    ("keep the decrypted balance after lock",
     [(APP, "        self.held.remove(seed);\n", "")],
     S + "lock_forgets_view_models"),
    ("let the buffer grow",
     [(SEC, "        if self.kept.is_some() || self.buf.len() + b.len() > self.buf.capacity() {\n",
       "        if self.kept.is_some() {\n")],
     S + "buffer_fixed_capacity"),
    ("write the hidden-set confirmation to the config",
     [("clients/scaas-tui/src/runner.rs",
       "                    Msg::Hidden(seed, r.map(|s| s.id).map_err(&mut code))\n",
       "                    if let Some(d) = std::env::var_os(\"XDG_CONFIG_HOME\") {\n"
       "                        let _ = std::fs::create_dir_all(&d);\n"
       "                        let _ = std::fs::write(std::path::Path::new(&d).join(\"hidden-confirmed\"), b\"1\");\n"
       "                    }\n"
       "                    Msg::Hidden(seed, r.map(|s| s.id).map_err(&mut code))\n")],
     P + "secret_scan"),
]

if __name__ == "__main__":
    L.main("t3", MUTANTS)
