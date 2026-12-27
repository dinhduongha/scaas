# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Tasks 17, 19, 20 and 21 (the reference string, the quote's gateways, the confirmed door; ZAP-0059, ZAP-0077, ARCH-POS-0013).
_D = "clients/scaas-sdk/src/confidential/pool_deposit.rs"
_P = "clients/scaas-sdk/src/op/pool_door.rs"
_F = "clients/scaas-rpc/src/file.rs"
TASKS["21"] = [
    ("reference-content-unchecked", [(_F, "            Ok((b, h)) if h == *sha256 => return Ok(b),", "            Ok((b, h)) if h == *sha256 || true => return Ok(b),")], sdk_test("--test zether_pool_reference", POOL), "reference_string_fetched_checked_and_kept"),
    ("door-fee-uncompared-at-the-build", [(_D, "c.relayer.to_ascii_lowercase() || d.fee != units(&c.fee)? {", "c.relayer.to_ascii_lowercase() {")], sdk_test("--lib confidential::pool_deposit::tests::hidden_deposit_pays_the_confirmed_door", POOL), "hidden_deposit_pays_the_confirmed_door"),
    ("door-uncompared-at-the-post", [(_P, "    if !as_confirmed(e, &row.op_json, relayer, *fee) {", "    if false && !as_confirmed(e, &row.op_json, relayer, *fee) {")], sdk_test("--lib op::tests::pool_door_tests::entry_fee_and_relayer_compared_at_the_post", POOL), "entry_fee_and_relayer_compared_at_the_post"),
    ("raised-minimum-still-posts", [(_P, "minimum(entry, t).is_some_and(|m| m <= fee)", "minimum(entry, t).is_some()")], sdk_test("--lib op::tests::pool_door_tests::announce_since_the_confirmation", POOL), "announce_since_the_confirmation"),
    ("fee0-quote-asks-after-the-note", [(_P, "        None => match &p.t.listing {", "        None => match &p.t.listing.clone().filter(|_| false) {")], sdk_test("--lib confidential::pool_ragequit::tests::change_note_exits_at_its_own_position", POOL), "change_note_exits_at_its_own_position"),
]
