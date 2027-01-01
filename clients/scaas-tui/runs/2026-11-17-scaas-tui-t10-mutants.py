# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T10's mutants (the SDK plan's runner form: clients/scaas-sdk/runs/mutants_lib.py): the plan's two (one
entry's form dropped from the table; the admin entry offered in the default build) and a creation's gate open without its
CREATE3 preview; each must turn the named test red. Modes `run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
T = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 "
A = T + "--features admin --test admin "
AD = "clients/scaas-tui/src/vm/admin.rs"
OPS = "clients/scaas-tui/src/vm/ops.rs"
RV = "clients/scaas-tui/src/vm/review.rs"
MUTANTS = [
    ("drop one entry's form (UARenounceRole)",
     [(AD, "    UaRenounceRole, admin_ua_renounce_role, \"UARenounceRole\", \"admin ua-renounce-role\" { target: s, bit: n }\n",
       "")],
     A + "every_admin_entry_has_a_form"),
    ("show the admin entry in the default build",
     [(OPS, "    #[cfg(feature = \"admin\")]\n    let all = all.chain([Op::Admin]);\n",
       "    let all = all.chain([Op::Admin]);\n")],
     T + "--test review admin_absent_by_default"),
    ("a creation's gate open without its CREATE3 preview",
     [(RV, "            && (!self.creation || matches!(self.preview, Some(Ok(_))))\n", "")],
     A + "create3_preview_drawn_whole"),
]

if __name__ == "__main__":
    L.main("t10", MUTANTS)
