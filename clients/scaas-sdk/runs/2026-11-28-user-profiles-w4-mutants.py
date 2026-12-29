# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""user-profiles wave 2, task W4 mutants: an operation marked `imported` (spec §10.1, §14; CLI-UPR-18) is neither read nor
sent before the user's word, `Op::follow_imported`, which only marks it `sent`; the same in the Soroban calls:
python3 clients/scaas-sdk/runs/2026-11-28-user-profiles-w4-mutants.py check | run [name]"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib  # noqa: E402

mutants_lib.PREFIX = "2026-11-28-user-profiles-"
mutants_lib.NOT_CODE = [
    ":!clients/scaas-sdk/runs/*-mutants.txt",
    ":!clients/scaas-sdk/runs/2026-11-27-user-profiles-summary.txt",
]

FO = "clients/scaas-sdk/src/op/follow.rs"
SU = "clients/scaas-sdk/src/op/submit.rs"
SO = "clients/scaas-sdk/src/wallet/families/soroban_ops.rs"
CAP = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
LIB = "cd clients/scaas-sdk && " + CAP + "--lib op::tests::"
TS = "cd clients/scaas-sdk && " + CAP + "--features user-profile,test-hooks --test user_profile "
SOR = "cd clients/scaas-sdk && " + CAP + "--features soroban --test soroban_ops "
STATE_READS = [(FO, 'if (was.is_terminal() && !reverted) || row.state == "imported" {', "if was.is_terminal() && !reverted {")]
MUTANTS = [
    ("Op::state reading an imported row", STATE_READS, LIB + "w4_imported_not_read_without_the_word"),
    ("Op::state reading an imported row (an attacker's import)", STATE_READS,
     TS + "w4_attacker_export_ops_never_sent_or_read"),
    ("earlier_on_lane reading an imported row (followed without the word)",
     [(SU, "        let op = Op { sdk: sdk.clone() };\n",
       "        let op = Op { sdk: sdk.clone() };\n        let _ = op.follow_imported(row.op.clone()).await;\n")],
     LIB + "w4_earlier_on_lane_counts_imported_unread"),
    ("earlier_on_lane skipping an imported row (the retry signed anew)",
     [(SU, 'if !same || row.state == "expired" {', 'if !same || row.state == "expired" || row.state == "imported" {')],
     LIB + "w4_earlier_on_lane_counts_imported_unread"),
    ("follow_imported accepting a terminal row",
     [(FO, 'if row.state != "imported" {', 'if row.state == "signed" || row.state == "sent" {')],
     LIB + "w4_follow_refuses_other_states"),
    ("follow_imported sending instead of following",
     [(FO, '                row.state = "sent".into();\n                row.imported = true;\n                state::put(&sdk, &row).await.map(drop)\n',
       "                super::submit::send(&sdk, row).await;\n                Ok(())\n")],
     LIB + "w4_follow_then_state_reads"),
    ("resume sending an imported row",
     [(SU, '                    if row.state == "signed"\n',
       '                    if (row.state == "signed" || row.state == "imported")\n')],
     LIB + "w4_resume_skips_imported"),
    ("resend accepting an imported row",
     [(SU, "if (row.state != \"signed\" && row.state != \"sent\") ||",
       "if (row.state != \"signed\" && row.state != \"sent\" && row.state != \"imported\") ||")],
     LIB + "w4_resend_after_follow"),
    ("soroban_follow reading an imported row",
     [(SO, 'if r.terminal() || r.state == "imported" {', "if r.terminal() {")],
     SOR + "w4_imported_soroban_op_not_followed_without_the_word"),
    ("soroban_resend accepting an imported row",
     [(SO, '                    || r.state == "imported"\n                    || r.name != "soroban"\n',
       '                    || r.name != "soroban"\n')],
     SOR + "w4_imported_soroban_op_not_followed_without_the_word"),
]

if __name__ == "__main__":
    mutants_lib.main("w4", MUTANTS)
