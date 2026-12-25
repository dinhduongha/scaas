# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The pre-merge review's hidden sets (W-1, S-1; ZAP-0078, CLI-SDK-0004): a hidden set's withdraw is its session's alone.
_ST = "clients/scaas-sdk/src/op/state.rs"
_SU = "clients/scaas-sdk/src/op/submit.rs"
_UN = "clients/scaas-sdk/src/vault/unlock.rs"
_H = sdk_test("--lib confidential::pool_withdraw::tests::hidden_set_withdraw_stays_in_the_session", POOL)
TASKS["G"] = [
    ("hidden-row-written-to-the-store", [(_SU, "Ok(hidden) => Row { hidden, ..row },", "Ok(_) => row,")], _H, "hidden true: the item"),
    ("hidden-row-announced", [(_ST, "    if row.hidden.is_none() {\n        let op", "    if true {\n        let op")], _H, "1 events"),
    ("hidden-lock-forgets-its-rows", [(_UN, "                left.extend(crate::op::state::abandon(self, k));", "                let _ = k;")], _H, "left: Some(0)"),
    ("hidden-lock-lists-an-ended-one", [(_ST, "gone.filter(|r| !r.terminal()).map(|r| r.op)", "gone.map(|r| r.op)")], _H, "left: Some(2)"),
    ("hidden-row-put-after-the-lock", [(_ST, "        if !open.contains_key(set) {", "        if !open.contains_key(set) && set.is_empty() {")], _H, "a write after the lock"),
]
