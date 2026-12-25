# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The fixes of the pre-merge review of PQZ pool L4 PR 1 in the taxed payment (T-, S-, L4P1- rows) and in the operation's row
(O- rows): five of each."""

_P = "clients/scaas-sdk/src/confidential/pqz_tax.rs"
_R = "clients/scaas-sdk/src/confidential/tax_read.rs"
_S = "clients/scaas-sdk/src/confidential/tax_seller.rs"
_O = "clients/scaas-sdk/src/op/state.rs"


def _rl4(where, test, edits):
    return (edits, sdk(f"{where} {test}"), test)


TASKS["RL4"] = [
    (
        "T-1-binding-without-its-mode",
        *_rl4(
            "--test confidential_tax",
            "tax_envelope_word_folds_the_mode",
            [
                (
                    _P,
                    "let binding = bind_mode(&binding, mode, Verification::Precompile);",
                    "let _ = bind_mode(&binding, mode, Verification::Precompile);",
                )
            ],
        ),
    ),
    (
        "T-2-salt-of-a-landed-row-alone",
        *_rl4(
            "--test confidential_tax",
            "tax_warns_a_payment_on_its_way",
            [(_P, '|| ((r.state != "signed" || r.detail != "SimRefused")', '|| (r.state == "landed"')],
        ),
    ),
    (
        "T-3-reread-of-an-earlier-ask",
        *_rl4(
            "--test confidential_tax_read",
            "tax_reread_asks_what_the_payment_asks_now",
            [(_P, "k.ask = ask.clone();", "let _ = ask.clone();")],
        ),
    ),
    (
        "S-5-agreement-of-two-nodes",
        *_rl4(
            "--test confidential_tax_read",
            "tax_agreement_needs_three_nodes",
            [(_R, "if majority && nodes < 3 {", "if majority && nodes < 1 {")],
        ),
    ),
    (
        "T-6-X-1-sellers-blob-of-one-discovered-node",
        *_rl4(
            "--test confidential_tax",
            "tax_received_not_from_a_discovered_node_alone",
            [(_S, "Purpose::FeedsDecryption,", "Purpose::Plain,")],
        ),
    ),
    (
        "O-1-late-copy-over-a-sent-row",
        *_rl4(
            "--test confidential_pqz",
            "a_late_refusal_never_covers_a_sent_row",
            [(_O, "*now.filter(|now| read.unmoved(now))? = row.clone();", "*now? = row.clone();")],
        ),
    ),
    (
        "O-4-removed-row-written-again",
        *_rl4(
            "--test confidential_pqz",
            "a_late_refusal_never_brings_a_removed_row_back",
            [
                (
                    _O,
                    "        *now.filter(|now| read.unmoved(now))? = row.clone();",
                    "        match now {\n            Some(now) if read.unmoved(now) => *now = row.clone(),\n"
                    "            Some(_) => return None,\n            None => st.ops.push(row.clone()),\n        }",
                )
            ],
        ),
    ),
    (
        "O-1-verdict-not-compared",
        *_rl4(
            "--lib",
            "a_held_copy_is_written_over_an_unmoved_row_alone",
            [
                (
                    _O,
                    "(&self.state, &self.verdict, &self.raw) == (&now.state, &now.verdict, &now.raw)",
                    "(&self.state, &self.raw) == (&now.state, &now.raw)",
                )
            ],
        ),
    ),
    (
        "O-2-any-kinds-target-in-the-lane",
        *_rl4(
            "--lib",
            "a_target_is_of_the_lane_on_a_router_alone",
            [
                (
                    _O,
                    'target.filter(|_| kind == "gov_router" && derived)',
                    "target.filter(|_| !kind.is_empty() && derived)",
                )
            ],
        ),
    ),
    (
        "S-3-a-sent-rows-record-gives-way",
        *_rl4(
            "--lib",
            "a_paid_payments_salts_outlive_the_unused_reads",
            [(_O, ".find(|(_, v)| !of_a_row(v))", ".find(|(_, v)| of_a_row(v) || !of_a_row(v))")],
        ),
    ),
]
