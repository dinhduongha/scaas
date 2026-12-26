# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The fixes of the review of PR 2, one or more for each row (D-1, D-2, E-1 to E-6, E-8, E-9, F-1, F-2); E-7, D-3, D-5 and D-6 change no
# behaviour.
_S = "clients/scaas-sdk/src/confidential"
_P = f"{_S}/pqz_pool"
_36R = SDK_FEATURES + ",zether-anon,user-profile,test-hooks"


def _lib(name, file, old, new, test, failure=None):
    return (name, [(file, old, new)], sdk_test(f"--offline --lib {test}", _36R + ",vectors"), failure or test)


def _own(name, file, old, new, target, test, failure=None):
    return (name, [(file, old, new)], sdk_test(f"--offline --test {target} {test}", _36R), failure or test)


def _room(name, file, call, test):
    return _lib(name, file, f"    {call}.await?;\n", "", test)


_PQZ = ("confidential_pqz", "pqz_rebuild_keeps_its_legs_and_their_order")
_ZETHER = ("confidential", "zether_rebuild_keeps_its_legs_and_their_order")

TASKS["36R"] = [
    _lib(
        "D-1-the-payee-is-the-nullifiers-word",
        f"{_P}/lines.rs",
        "let to = paid_to(s, &code);",
        "let to = Some(n.recipient.0);",
        "a_line_goes_on_after_a_merged_hidden_withdraw",
    ),
    _lib(
        "D-1-one-record-stops-every-line",
        f"{_P}/lines.rs",
        "        self.unread.fetch_or(bad, Relaxed);\n        bad\n",
        "        self.unread.fetch_or(bad, Relaxed);\n        false\n",
        "an_unreadable_payout_stops_its_own_line_alone",
    ),
    _lib(
        "D-1-an-unread-record-is-kept-as-read",
        f"{_P}/scan.rs",
        "(st.pos.unread, st.pos.asked) = (true, vec![src]);",
        "(st.pos.unread, st.pos.asked) = (false, vec![src]);",
        "an_unreadable_payout_stops_its_own_line_alone",
        "healed",
    ),
    _lib(
        "D-1-the-auditors-payee-is-the-nullifiers-word",
        f"{_P}/audit.rs",
        "recipient: p.payee(s).await?.map(|u| hex(&u)),",
        "recipient: (!s.nullifier.recipient.is_zero()).then(|| hex(s.nullifier.recipient.as_slice())),",
        "the_payee_of_a_merged_payout_is_read_from_its_blob",
    ),
    _lib(
        "D-2-step-b-to-the-nullifiers-epoch",
        f"{_P}/owed.rs",
        "None => a.auditorEpoch,",
        "None => s.nullifier.auditorEpoch,",
        "a_step_b_goes_to_the_auditor_of_its_step_a",
    ),
    _lib(
        "D-2-the-link-to-the-nullifiers-epoch",
        f"{_P}/owed.rs",
        "Some(_) => l.auditorEpoch,",
        "Some(_) => s.nullifier.auditorEpoch,",
        "a_record_says_what_it_owes",
    ),
    _lib(
        "E-1-a-step-one-whose-step-two-no-build-makes",
        f"{_P}/availability.rs",
        "if self.modes.offchain && !super::complete::OFFCHAIN =>",
        "if self.modes.offchain && super::complete::OFFCHAIN =>",
        "pqz_signers_absent_is_named",
        "AnonDepositUnavailable",
    ),
    _lib(
        "E-2-a-contradiction-is-the-nodes-fault",
        f"{_P}/pages.rs",
        "Ok(Taken::Untrue) => return Ok(End::Untrue),",
        "Ok(Taken::Untrue) => return Ok(End::Failed(node_fault())),",
        "a_lying_first_node_stops_no_withdraw",
    ),
    _lib(
        "E-3-step-two-without-a-listing-check",
        "clients/scaas-sdk/src/op/pool_door.rs",
        '            | "mtxPoolDepositComplete"\n',
        "",
        "a_step_two_goes_where_it_is_listed",
    ),
    _lib(
        "E-3-an-entry-without-a-rule",
        "clients/scaas-sdk/src/op/pool_door.rs",
        '            | "mtxPoolDepositComplete"\n',
        "",
        "every_pqz_pool_entry_has_its_rule",
        "mtxPoolDepositComplete",
    ),
    _lib(
        "E-4-another-sources-unproved-records-kept",
        f"{_P}/scan.rs",
        "            st.unproved_since(base);\n",
        "            _ = base;\n",
        "a_node_lost_at_any_request_hands_over",
    ),
    _own(
        "E-5-step-one-asks-room-for-itself-alone",
        f"{_P}/hidden.rs",
        "super::public::room(sdk, 2).await?;",
        "super::public::room(sdk, 1).await?;",
        "confidential_pqz_pool",
        "a_step_one_needs_room_for_both_rows",
    ),
    _room(
        "E-5-a-spend-proved-without-room",
        f"{_P}/spend.rs",
        "super::public::room(sdk, owed.len().saturating_add(1))",
        "a_withdraw_without_room_for_its_row_is_not_proved",
    ),
    _room("E-5-a-step-two-without-room", f"{_P}/complete.rs", "super::public::room(sdk, 1)", "pqz_signers_absent_is_named"),
    _room("E-5-an-owed-step-without-room", f"{_P}/owed.rs", "super::public::room(sdk, 1)", "pqz_signers_absent_is_named"),
    _room(
        "E-5-a-ragequit-without-room",
        f"{_P}/ragequit.rs",
        "super::public::room(sdk, 1)",
        "a_public_ragequit_is_proved_and_waits_for_its_key",
    ),
    _room(
        "E-5-a-zether-withdraw-without-room",
        f"{_S}/pool_withdraw.rs",
        "super::pool::room(sdk, &c.scan.seed)",
        "withdraw_refused_before_a_proof",
    ),
    _room(
        "E-5-a-zether-deposit-without-room",
        f"{_S}/pool_deposit.rs",
        "super::pool::room(sdk, &r.seed)",
        "hidden_deposit_pays_the_confirmed_door",
    ),
    _room(
        "E-5-a-zether-ragequit-without-room",
        f"{_S}/pool_ragequit.rs",
        "super::pool::room(sdk, &r.scan.seed)",
        "public_deposit_exits_by_its_label",
    ),
    _lib(
        "E-6-a-pool-row-sent-by-the-quotes-figure",
        "clients/scaas-sdk/src/op/submit.rs",
        "variants.or(row.pqz_pool.as_ref().map(|p| p.variants.as_slice()))",
        "variants",
        "a_row_sent_by_its_payer_takes_its_own_figure",
    ),
    _lib(
        "E-8-a-lost-read-told-as-unavailable",
        f"{_P}/availability.rs",
        "let (f, _) = a.await?;",
        "let (f, _) = a.await.map_err(|_| SdkError::AnonDepositUnavailable)?;",
        "availability_names_what_does_not_fit",
        "the read's own error",
    ),
    _lib(
        "E-9-the-last-block-of-a-spend-alone",
        f"{_P}/tries.rs",
        "if let Some(until) = row.until {",
        "if let Some(until) = row.until.filter(|_| matches!(row.class, Class::FirstSpend | Class::Continuation)) {",
        "nothing_is_sent_past_its_last_block",
    ),
    _own(
        "F-1-a-pqz-rebuild-in-a-new-order",
        f"{_S}/pqz_debit.rs",
        "        Some(_) => all,\n        None => picked(",
        "        Some(_) | None => picked(",
        *_PQZ,
    ),
    _own(
        "F-1-a-pqz-rebuild-draws-its-decoys-again",
        "clients/scaas-sdk/src/op/rebuild.rs",
        "(real.contains(u) || usable(u)).then_some(*u)",
        "(real.contains(u) && usable(u)).then_some(*u)",
        *_PQZ,
    ),
    _own(
        "F-1-a-zether-rebuild-in-a-new-order",
        f"{_S}/zether.rs",
        "                            Some(_) => all,\n                            None => {",
        "                            Some(_) | None => {",
        *_ZETHER,
    ),
    _own(
        "F-1-a-zether-rebuild-keeps-a-decoy-the-token-refuses",
        "clients/scaas-sdk/src/op/rebuild.rs",
        "(real.contains(u) || usable(u)).then_some(*u)",
        "(real.contains(u) || usable(u) || !real.is_empty()).then_some(*u)",
        *_ZETHER,
    ),
    _own(
        "F-1-another-count-of-decoys",
        "clients/scaas-sdk/src/op/rebuild.rs",
        ".filter(|l| Some(l.len() as u64) == count && real",
        ".filter(|l| count.is_some() && real",
        *_ZETHER,
        "decoys",
    ),
    _lib(
        "F-2-an-altered-item-is-believed",
        f"{_P}/kept.rs",
        "text.filter(own).ok_or(SdkError::VaultFormat)",
        "text.filter(|t| own(t) || !t.is_empty()).ok_or(SdkError::VaultFormat)",
        "a_lost_or_altered_item_is_read_again",
    ),
    _lib(
        "F-2-a-lost-item-ends-every-scan",
        f"{_P}/scan.rs",
        "Err(SdkError::VaultFormat) => once(on, r, opening, true).await,",
        "Err(SdkError::VaultFormat) => once(on, r, opening, false).await,",
        "a_lost_or_altered_item_is_read_again",
    ),
    _lib(
        "F-2-a-lost-item-is-not-kept-again",
        f"{_P}/kept.rs",
        "|n: &Name| self.whole && self.names.contains(n) && !new(n);",
        "|n: &Name| self.names.contains(n) && !new(n);",
        "a_lost_or_altered_item_is_read_again",
    ),
    _lib(
        "F-2-a-lost-entry-is-passed-over",
        f"{_P}/scan.rs",
        "None => o.lost.push(n.clone()),",
        "None => {}",
        "a_lost_or_altered_item_is_read_again",
    ),
]
