# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 7's part in scaas-rpc (key-refresh Task 3): the batch call, the start, the groups of a round.
_E = "clients/scaas-rpc/src/evm.rs"
_P = "clients/scaas-rpc/src/pool.rs"
TASKS["7r"] = [
    (
        "refused-plain-call-is-the-contracts-answer",
        [(_E, ".map_err(|e| ReadError::Failure(transport(at.endpoint, &e)))?;\n        if r.len() != b.word {", ".map_err(|e| read_error(at.endpoint, &e, self.decode))?;\n        if r.len() != b.word {")],
        rpc_test("--test evm_fakes a_failed_call_is_not_halved_and_a_refused_plain_call_is_one"),
        "a_failed_call_is_not_halved_and_a_refused_plain_call_is_one",
    ),
    (
        "held-words-taken-without-their-hash",
        [(_E, "if let Some(of) = of.filter(|w| scaas_ua::keccak256(&w.concat())[..] == hash[..]) {", "if let Some(of) = of.filter(|_| !hash.is_empty()) {")],
        rpc_test("--test evm_fakes an_equal_hash_answers_the_held_words"),
        "the node's word, not the held one",
    ),
    (
        "read-ends-at-the-lists-end",
        [(_P, "order.rotate_left(k);", "order.drain(..k);")],
        rpc_test("--test pool a_failover_read_goes_round_from_the_named_start"),
        "a_failover_read_goes_round_from_the_named_start",
    ),
    (
        "groups-the-rotations-alone",
        [(_P, "if first_group(&from, need, &mut g, &ok) {", "if false && first_group(&from, need, &mut g, &ok) {")],
        rpc_test("--test pool a_round_asks_every_source_once_in_one_order"),
        "a_round_asks_every_source_once_in_one_order",
    ),
    (
        "group-of-discovered-nodes-alone",
        [(_P, "                    && (purpose == Purpose::Plain || g.iter().any(|&i| trusted(i)))\n                    && !asked", "                    && !asked")],
        rpc_test("--test pool a_round_asks_every_source_once_in_one_order"),
        "a_round_asks_every_source_once_in_one_order",
    ),
]
