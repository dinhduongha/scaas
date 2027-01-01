# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 30: the head a spend is proved on and what a spend still owes, one guard removed a mutant.
_TIP = "clients/scaas-sdk/src/confidential/pqz_pool/tip.rs"
_OW = "clients/scaas-sdk/src/confidential/pqz_pool/owed.rs"
_LABEL = "tip::tests::the_path_of_a_label_leads_to_the_association_root"
_RECORD = "owed::tests::a_record_says_what_it_owes"


def _m30(name, file, old, new, test):
    f = SDK_FEATURES + ",zether-anon,user-profile,vectors,test-hooks"
    run = sdk_test(f"--offline --lib confidential::pqz_pool::{test}", f)
    return (name, [(file, old, new)], run, test.rsplit("::", 1)[1])


TASKS["30"] = [
    _m30("excluded-label-given-a-path", _TIP, "!d.excluded && d.status == LANDED", "d.status == LANDED", _LABEL),
    _m30("sunk-label-given-a-path", _TIP, "!d.excluded && d.status == LANDED", "!d.excluded", _LABEL),
    _m30(
        "foreign-leaves-the-callers-fault",
        _TIP,
        "leaf_path(token, all, index.into(), root).map_err(|_| node_fault())?",
        "leaf_path(token, all, index.into(), root)?",
        "tip::tests::the_path_of_a_note_leads_to_the_heads_newest_root",
    ),
    _m30(
        "leaves-of-the-head-not-counted",
        _TIP,
        "kept.len() as u64 + self.leaves.len() as u64",
        "kept.len() as u64",
        "tip::tests::the_path_of_a_note_leads_to_the_heads_newest_root",
    ),
    _m30("paid-step-a-still-owed", _OW, "step_a(s) && !a.consumed", "step_a(s)", _RECORD),
    _m30("public-spend-owes-a-step-b", _OW, "step_a(s) && !a.consumed", "!a.consumed", _RECORD),
    _m30("landed-link-still-owed", _OW, "commit != El::ZERO && !l.linked", "commit != El::ZERO", _RECORD),
    _m30(
        "step-b-before-the-link",
        _OW,
        "        (Some((_, fee)), _) => Some((Tx::Link, *fee)),\n        (None, Some((.., fee))) => Some((Tx::StepB, *fee)),\n",
        "        (_, Some((.., fee))) => Some((Tx::StepB, *fee)),\n        (Some((_, fee)), None) => Some((Tx::Link, *fee)),\n",
        "trace::pool_link_prepare_requests_equal_for_every_outcome",
    ),
    _m30(
        "step-b-ends-on-the-links-event",
        _OW,
        "                Tx::Link => 4,\n                _ if modes.second => 8,\n                _ => 5,\n",
        "                _ if modes.second => 8,\n                _ => 4,\n",
        "owed::tests::a_step_b_is_proved_from_the_scan_and_again_after_a_rotation",
    ),
]
