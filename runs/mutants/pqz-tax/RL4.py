# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The fixes of the pre-merge review of PQZ pool L4 PR 1 in the taxed payment (T-, S-, L4P1- rows) and in the operation's row
(O- rows), and of its fix check (T-4, T-5, T-7, L4P1-01)."""

_P = "clients/scaas-sdk/src/confidential/pqz_tax.rs"
_R = "clients/scaas-sdk/src/confidential/tax_read.rs"
_V = "clients/scaas-sdk/src/confidential/pqz_received.rs"
_SHARED = "clients/scaas-sdk/src/confidential/tax_shared.rs"
_O = "clients/scaas-sdk/src/op/state.rs"
_G = "clients/scaas-sdk/src/op/submit.rs"
_M = "clients/scaas-sdk/src/tax/seller.rs"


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
        # a build is refused by the account's debit in flight too (`hold::debit`, the same `LaneCommitted`); a review goes on past
        # that, and this line alone says what may still land
        "T-2-salt-of-a-landed-row-alone",
        [(_P, "x.pays(&slot.name) && x.may_land()", 'x.pays(&slot.name) && x.state == "landed"')],
        sdk("--test confidential_tax taxpay_pqz_live_binds"),
        "called `Option::unwrap()` on a `None` value",
    ),
    (
        "T-2-reference-of-another-landed-row-alone",
        *_rl4(
            "--test confidential_tax",
            "tax_warns_paid_pay_id",
            [(_O, "r.end() != Some(End::Expired) && (named", "r.state == \"landed\" && (named")],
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
            [(_SHARED, "if majority && nodes < 3 {", "if majority && nodes < 1 {")],
        ),
    ),
    (
        "T-6-X-1-sellers-blob-of-one-discovered-node",
        *_rl4(
            "--test confidential_tax",
            "tax_received_not_from_a_discovered_node_alone",
            [(_V, "&chain_profile), PURPOSE, |at| {", "&chain_profile), scaas_rpc::Purpose::Plain, |at| {")],
        ),
    ),
    (
        "O-1-late-copy-over-a-sent-row",
        *_rl4(
            "--test confidential_pqz",
            "a_late_refusal_never_covers_a_sent_row",
            [(_O, "now.filter(|now| read.unmoved(now))?.become_copy(row);", "now?.become_copy(row);")],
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
                    "        now.filter(|now| read.unmoved(now))?.become_copy(row);",
                    "        match now {\n            Some(now) if read.unmoved(now) => now.become_copy(row),\n"
                    "            Some(_) => return None,\n            None => ops.push(row.clone()),\n        }",
                )
            ],
        )[:2],
        "not written again",
    ),
    (
        "O-1-verdict-not-compared",
        *_rl4(
            "--lib",
            "a_held_copy_is_written_over_an_unmoved_row_alone",
            [
                (
                    _O,
                    "(&self.state, &self.verdict) == (&now.state, &now.verdict)",
                    "self.state == now.state",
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
            [(_O, "free(true).or_else(|| free(false))", "free(true).filter(|_| false).or_else(|| self.tax.keys().next().cloned())")],
        ),
    ),
    (
        "T-4-gateways-refusal-without-its-data",
        *_rl4(
            "--test confidential_tax",
            "tax_rebuild_after_a_gateways_refusal",
            [
                (
                    _G,
                    "let all = [Some(code.as_str()), data, detail.as_deref()];",
                    "let all = [Some(code.as_str()), data.and(None), detail.as_deref()];",
                )
            ],
        ),
    ),
    (
        "T-5-refused-statement-is-no-change",
        *_rl4(
            "--test confidential_tax",
            "tax_second_in_flight_refused_then_rebuilt",
            [(_P, '    "AuthRejected()",\n', '    "AuthAccepted()",\n')],
        ),
    ),
    (
        "T-7-S-4-payee-read-first",
        *_rl4(
            "--test confidential_tax_read",
            "tax_read_batch",
            [
                (
                    _R,
                    "let sellers: BTreeSet<W> = ask.also.iter().copied().chain([ask.payee]).collect();",
                    "let also = ask.also.iter().copied().filter(|s| *s != ask.payee);\n"
                    "    let sellers: Vec<W> = [ask.payee].into_iter().chain(also).collect();",
                ),
                (
                    _R,
                    "let mut accounts = sellers.clone();",
                    "let mut accounts: BTreeSet<W> = sellers.iter().copied().collect();",
                ),
            ],
        ),
    ),
    (
        "L4P1-01-unscaled-price-refused",
        *_rl4(
            "--test confidential_tax",
            "tax_seller_match",
            [
                (
                    _M,
                    "invoice_net: price.and_then(|p| shielded(p, scale).ok()),",
                    "invoice_net: price.map(|p| shielded(p, scale)).transpose()?,",
                )
            ],
        ),
    ),
]
