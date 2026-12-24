# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 15b's reads of a token with openings (PQP-0020, PQP-0092, PQP-0112): the payee's sink check in the scan, each killed by its
# named test, run alone (feature vectors), with that test's own failure text.
_R15B = f"{UA}/src/facade/pqz_pool/read.rs"
_S15B = f"{UA}/src/facade/pqz_pool/sink.rs"


def _t15b(name, target="pqz_pool_opening"):
    return ua_test(f"--features vectors --test {target} -- --exact {name}")


TASKS["15b"] = [
    (
        "sink-check-skipped",
        [(_R15B, "|| !self.opening || e.k == 0 {\n", "|| self.opening || e.k == 0 {\n")],
        _t15b("pass_with_other_deposits_credit_dropped"),
        "another leg's seed",
    ),
    (
        "sink-check-before-the-leaf",
        [(_R15B, "        if !matches!(m, Match::At(_)) || !self.opening", "        if matches!(m, Match::Absent) || !self.opening")],
        _t15b("no_number_before_the_leaf_check"),
        "no leaf of the note",
    ),
    (
        "sink-amount-not-the-deposits",
        [(_R15B, "            Some(v) if v == e.v || !e.by_deposit => m,\n", "            Some(_) => m,\n")],
        _t15b("deposit_held_to_its_credits_amount"),
        "land false",
    ),
    (
        "sink-auditor-opening-not-compared",
        [(_S15B, "leg(&a.v, 1) == sink && self.opening_is(a, t, &pool, seed),\n", "leg(&a.v, 1) == sink,\n")],
        _t15b("only_o_a_changed_record_dropped"),
        "empty(&run(&bad_oa(&o.c)))",
    ),
    (
        "sink-fault-drops-the-note",
        [(_S15B, "enc.map_err(|_| Error::InternalFault)? else {\n", "enc.unwrap_or(None) else {\n")],
        _t15b("a_fault_is_not_an_argument", "pqz_fault"),
        "failed: payee: block",
    ),
]
